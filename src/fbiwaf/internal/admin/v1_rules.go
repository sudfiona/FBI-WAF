package admin

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"fbiwaf/internal/config"
	"fbiwaf/internal/rules"
	"fbiwaf/internal/ruleset"
)

func (s *Server) v1RuleCreate(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ID      string `json:"id"`
		Content string `json:"content"`
		Enabled *bool  `json:"enabled"`
	}
	if !v1Decode(w, r, &in) {
		return
	}
	err := s.v1SaveManagedRule(in.ID, in.Content, true, false, in.Enabled)
	s.v1Mutation(w, err, map[string]any{"id": in.ID, "saved": true})
}

func (s *Server) v1RuleDelete(w http.ResponseWriter, r *http.Request, id string) {
	err := s.v1SaveManagedRule(id, "", false, true, nil)
	s.v1Mutation(w, err, map[string]any{"id": id, "deleted": true})
}

// Each v1-managed rule owns a dedicated file. Embedded and subscription files
// cannot be rewritten by this API; they may still be enabled/disabled.
func (s *Server) v1SaveManagedRule(id, content string, create, remove bool, enabled *bool) error {
	if !validSiteID(id) {
		return fmt.Errorf("rule id must contain 1-64 letters, digits, dots, dashes or underscores")
	}
	if len(content) > MaxBodyBytes {
		return fmt.Errorf("rule content exceeds 1 MiB")
	}
	s.configMu.Lock()
	defer s.configMu.Unlock()
	cur := s.rt.Config()
	if len(cur.Rules.Files) == 0 {
		return fmt.Errorf("configure rules.files before creating custom rules")
	}
	dir, err := filepath.Abs(filepath.Dir(cur.Rules.Files[0]))
	if err != nil {
		return err
	}
	path := filepath.Join(dir, "v1-"+id+".conf")
	if st, err := os.Lstat(path); err == nil && !st.Mode().IsRegular() {
		return fmt.Errorf("managed rule path is not a regular file")
	}
	registered := false
	for _, p := range cur.Rules.Files {
		a, _ := filepath.Abs(p)
		if a == path {
			registered = true
		}
	}
	if !create && !registered {
		return fmt.Errorf("only v1-managed rule content can be changed or deleted")
	}
	for _, row := range s.rt.Engine().Items("", "", 0) {
		if row.ID == id && create {
			return errV1Conflict
		}
	}
	old, oldErr := os.ReadFile(path)
	if create && oldErr == nil {
		return errV1Conflict
	}
	if !create && oldErr != nil {
		return oldErr
	}
	if !remove {
		parsed, errs := rules.ParseFile(path, content)
		if len(errs) > 0 {
			return fmt.Errorf("invalid rule syntax: %s", errs[0])
		}
		if len(parsed) != 1 {
			return fmt.Errorf("content must contain exactly one root rule")
		}
		rootID := ""
		for _, a := range parsed[0].Actions {
			if a.Name == "id" {
				rootID = a.Arg
			}
		}
		if rootID != id {
			return fmt.Errorf("rule id action must match the resource id")
		}
		for _, line := range strings.Split(content, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(strings.ToLower(line), "secrule ") || strings.HasPrefix(strings.ToLower(line), "secaction ") {
				continue
			}
			return fmt.Errorf("unsupported directive or multiline rule; use complete SecRule/SecAction lines")
		}
	}
	b, err := json.Marshal(cur)
	if err != nil {
		return err
	}
	var next config.Config
	if err := json.Unmarshal(b, &next); err != nil {
		return err
	}
	if create {
		next.Rules.Files = append(next.Rules.Files, path)
	}
	if remove {
		files := make([]string, 0, len(next.Rules.Files))
		for _, p := range next.Rules.Files {
			a, _ := filepath.Abs(p)
			if a != path {
				files = append(files, p)
			}
		}
		next.Rules.Files = files
	}
	if enabled != nil || remove {
		ids := make([]string, 0, len(next.Rules.Disabled))
		for _, v := range next.Rules.Disabled {
			if v != id {
				ids = append(ids, v)
			}
		}
		if enabled != nil && !*enabled && !remove {
			ids = append(ids, id)
		}
		next.Rules.Disabled = ids
	}
	if err := config.Validate(&next); err != nil {
		return err
	}
	// Build and validate the complete prospective set before replacing disk or
	// the active engine. A bad sibling file cannot silently erase live rules.
	files := ruleset.Load()
	total := 0
	for _, p := range next.Rules.Files {
		a, _ := filepath.Abs(p)
		var data []byte
		if a == path {
			data = []byte(content)
		} else {
			st, e := os.Stat(p)
			if e != nil || !st.Mode().IsRegular() {
				// Embedded rule resources are present in ruleset.Load even though
				// they have no filesystem path. Preserve them for atomic reload.
				if embedded, ok := files[p]; ok {
					data = []byte(embedded)
				} else {
					return fmt.Errorf("configured rule file unavailable")
				}
			} else {
				if st.Size() > maxRuleFileBytes {
					return fmt.Errorf("configured rule file too large")
				}
				data, err = os.ReadFile(p)
				if err != nil {
					return err
				}
			}
		}
		total += len(data)
		if total > maxRuleTotalBytes {
			return fmt.Errorf("rule set exceeds 32 MiB")
		}
		if _, errs := rules.ParseFile(p, string(data)); len(errs) > 0 {
			return fmt.Errorf("configured rule syntax invalid")
		}
		files[p] = string(data)
	}
	if !remove {
		if err := v1AtomicRuleFile(path, []byte(content)); err != nil {
			return err
		}
	}
	if err := s.saveAndReload(&next); err != nil {
		if !remove {
			if oldErr == nil {
				_ = v1AtomicRuleFile(path, old)
			} else {
				_ = os.Remove(path)
			}
		}
		return err
	}
	s.rt.Engine().Load(files)
	s.rt.Engine().SetDisabled(next.Rules.Disabled)
	if remove {
		_ = os.Remove(path)
	}
	return nil
}

func v1AtomicRuleFile(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".v1-rule-*")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if err := f.Chmod(0600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}
