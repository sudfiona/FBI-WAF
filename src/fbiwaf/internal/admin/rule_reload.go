package admin

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"fbiwaf/internal/rules"
	"fbiwaf/internal/ruleset"
)

// prepareRuleReload builds the complete prospective snapshot before either a
// rule file or the engine is replaced. Caller holds configMu. A replacement
// affects registered paths only, preserving the legacy file editor contract.
func (s *Server) prepareRuleReload(replacementPath, content string) (*rules.Compiled, error) {
	files := ruleset.Load()
	total := 0
	for _, p := range s.rt.Config().Rules.Files {
		abs, err := filepath.Abs(p)
		if err != nil {
			return nil, fmt.Errorf("rule path %q: %w", p, err)
		}
		var data []byte
		if replacementPath != "" && sameReloadPath(abs, replacementPath) {
			data = []byte(content)
		} else {
			data, err = readReloadRule(p)
			if err != nil {
				// Only exact built-in resource names may fall back when absent.
				if embedded, ok := files[p]; ok && os.IsNotExist(err) {
					data = []byte(embedded)
				} else {
					return nil, fmt.Errorf("rule file %q: %w", p, err)
				}
			}
		}
		total += len(data)
		if len(data) > maxRuleFileBytes || total > maxRuleTotalBytes {
			return nil, fmt.Errorf("rule file %q exceeds 8 MiB or rule set exceeds 32 MiB", p)
		}
		files[p] = string(data)
	}
	return rules.Compile(files)
}

func sameReloadPath(a, b string) bool {
	if a == b {
		return true
	}
	if runtime.GOOS != "windows" || !strings.EqualFold(a, b) {
		return false
	}
	// Check identity as well: Windows directories can opt into case-sensitive
	// names, in which case merely folding two strings would conflate files.
	left, le := os.Stat(a)
	right, re := os.Stat(b)
	return le == nil && re == nil && os.SameFile(left, right)
}

func readReloadRule(path string) ([]byte, error) {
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
