package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"fbiwaf/internal/config"
	"fbiwaf/internal/rules"
	"fbiwaf/internal/ruleset"
	"fbiwaf/internal/subscribe"
	"fbiwaf/internal/update"
)

// prepareRules validates the complete prospective set without touching live
// rules or runtime configuration. Missing operator files are never skipped.
func prepareRules(cfg *config.Config) (*rules.Compiled, error) {
	return prepareProcessRules(cfg, readProcessRule, false)
}

func prepareProcessRules(cfg *config.Config, read func(string) ([]byte, error), preflight bool) (*rules.Compiled, error) {
	files := ruleset.Load()
	total := 0
	for _, path := range cfg.Rules.Files {
		data, err := read(path)
		if err != nil {
			if embedded, ok := files[path]; ok && os.IsNotExist(err) {
				data = []byte(embedded)
			} else {
				return nil, fmt.Errorf("rule file %q: %w", path, err)
			}
		}
		total += len(data)
		if total > 32<<20 {
			return nil, fmt.Errorf("rule set exceeds 32 MiB")
		}
		files[path] = string(data)
	}
	if preflight {
		// File operators resolve dependencies from disk during ParseFile. Until
		// those dependencies have their own frozen snapshot, do not approve any
		// prospective set that uses them (including unchanged local rules).
		for name, body := range files {
			parsed, errs := rules.ParseFile(name, body)
			if len(errs) != 0 {
				return nil, fmt.Errorf("rule file %q: %v", name, errs)
			}
			if err := rejectUpdateFileOperators(parsed); err != nil {
				return nil, err
			}
		}
	}
	return rules.Compile(files)
}

func rejectUpdateFileOperators(parsed []*rules.Rule) error {
	for _, rule := range parsed {
		switch rule.Op.Name {
		case "pmfromfile", "pmf", "ipmatchfromfile":
			return fmt.Errorf("rule file %q:%d: subscription preflight does not support disk-dependent @%s", rule.File, rule.Line, rule.Op.Name)
		}
		if err := rejectUpdateFileOperators(rule.Chain); err != nil {
			return err
		}
	}
	return nil
}

// processRulePath is only a physical matching key. Compilation must retain the
// configured logical path, including basename overrides of embedded rules.
func processRulePath(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	return filepath.Clean(abs), nil
}

func duplicateProcessRulePath[V any](paths map[string]V, key string) bool {
	if _, exists := paths[key]; exists {
		return true
	}
	if runtime.GOOS == "windows" {
		// Reject ambiguous aliases, but never accept an unconfigured path merely
		// by case folding: Windows also supports case-sensitive directories.
		for path := range paths {
			if strings.EqualFold(path, key) {
				return true
			}
		}
	}
	return false
}

// The byte overlay cannot model filesystem aliases across atomic replacement
// or deletion. Reject symlink ancestors as well as symlink leaves; unchanged
// local paths remain subject to the same restriction during this preflight.
func rejectUpdateSymlinkPath(path string) error {
	var parents []string
	for {
		parents = append(parents, path)
		parent := filepath.Dir(path)
		if parent == path {
			break
		}
		path = parent
	}
	for i := len(parents) - 1; i >= 0; i-- {
		info, err := os.Lstat(parents[i])
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("subscription preflight: symlink rule path %q is unsupported", parents[i])
		}
	}
	return nil
}

func rejectUpdateRuleAliases(configured map[string]bool, target string) error {
	info, err := os.Stat(target)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	for path := range configured {
		if path == target {
			continue
		}
		other, err := os.Stat(path)
		if err == nil && os.SameFile(info, other) {
			return fmt.Errorf("subscription preflight: configured rule %q aliases managed path %q", path, target)
		}
	}
	return nil
}

// validateUpdateCandidate compiles what loadRules would read after installation,
// without publishing an engine or changing configuration. This is a validation
// gate, not a multi-file publication transaction or a lock against config reload.
func validateUpdateCandidate(ctx context.Context, cfg *config.Config, rulesDir string, snapshot update.CandidateSnapshot) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if cfg == nil || len(cfg.Rules.Files) == 0 {
		return fmt.Errorf("subscription preflight: no configured rule consumption paths")
	}
	target, err := processRulePath(rulesDir)
	if err != nil {
		return err
	}
	if err := rejectUpdateSymlinkPath(target); err != nil {
		return err
	}
	activeDir, err := processRulePath(filepath.Dir(cfg.Rules.Files[0]))
	if err != nil || activeDir != target {
		return fmt.Errorf("subscription preflight: current rule directory differs from update target")
	}
	configured := make(map[string]bool, len(cfg.Rules.Files))
	for _, path := range cfg.Rules.Files {
		key, err := processRulePath(path)
		if err != nil {
			return err
		}
		if duplicateProcessRulePath(configured, key) {
			return fmt.Errorf("subscription preflight: duplicate configured rule path %q", path)
		}
		if err := rejectUpdateSymlinkPath(key); err != nil {
			return err
		}
		configured[key] = true
	}
	overlay := make(map[string][]byte, len(snapshot.Files))
	for _, file := range snapshot.Files {
		if file.Kind != subscribe.KindRules {
			return fmt.Errorf("subscription preflight: unsupported unconsumed kind %q", file.Kind)
		}
		if file.Name == "" || file.Name != file.ID || filepath.Base(file.Name) != file.Name || strings.ContainsAny(file.Name, "/\\:\x00") || file.Name == "." || file.Name == ".." {
			return fmt.Errorf("subscription preflight: invalid candidate name %q", file.Name)
		}
		key, err := processRulePath(filepath.Join(rulesDir, file.Name))
		if err != nil {
			return err
		}
		if duplicateProcessRulePath(overlay, key) {
			return fmt.Errorf("subscription preflight: duplicate candidate path %q", file.Name)
		}
		if !configured[key] {
			return fmt.Errorf("subscription preflight: candidate %q is not consumed by rules.files", file.Name)
		}
		if err := rejectUpdateRuleAliases(configured, key); err != nil {
			return err
		}
		if len(file.Data) > maxRuleFileBytes {
			return fmt.Errorf("subscription preflight: candidate %q exceeds 8 MiB", file.Name)
		}
		overlay[key] = file.Data
	}
	for _, name := range snapshot.RemovedNames {
		key, err := processRulePath(filepath.Join(rulesDir, name))
		if err != nil {
			return err
		}
		if configured[key] {
			return fmt.Errorf("subscription preflight: configured rule file %q would be removed", name)
		}
		if err := rejectUpdateRuleAliases(configured, key); err != nil {
			return err
		}
	}
	_, err = prepareProcessRules(cfg, func(path string) ([]byte, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		key, err := processRulePath(path)
		if err != nil {
			return nil, err
		}
		if data, ok := overlay[key]; ok {
			return data, nil
		}
		return readProcessRule(path)
	}, true)
	if err != nil {
		return fmt.Errorf("subscription preflight: %w", err)
	}
	return ctx.Err()
}

func readProcessRule(path string) ([]byte, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > maxRuleFileBytes {
		return nil, fmt.Errorf("expected regular rule file no larger than 8 MiB")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err = f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("expected regular rule file")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxRuleFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxRuleFileBytes {
		return nil, fmt.Errorf("rule file exceeds 8 MiB")
	}
	return data, nil
}

func loadRules(engine *rules.Engine, cfg *config.Config) (rules.Stats, error) {
	candidate, err := prepareRules(cfg)
	if err != nil {
		return engine.Stats(), err
	}
	engine.Replace(candidate)
	st := engine.Stats()
	log.Printf("[rules] 已完整加载 %d 条规则 / %d 条链式规则 / %d 条带字面量预过滤器", st.Rules, st.Chained, st.Gated)
	return st, nil
}
