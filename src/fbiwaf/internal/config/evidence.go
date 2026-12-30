package config

import (
	"fmt"
	"path/filepath"
	"strings"
)

// Evidence configures the local append-only decision journal, not raw traffic.
// All fields are startup-only. A full journal never evicts previous evidence.
type Evidence struct {
	Path            string `json:"path,omitempty"`
	MaxIndexEntries int    `json:"max_index_entries,omitempty"`
	MaxRecordBytes  int    `json:"max_record_bytes,omitempty"`
	MaxFileBytes    int64  `json:"max_file_bytes,omitempty"`
	FailureMode     string `json:"failure_mode,omitempty"`
}

func ValidateEvidence(c *Config) error {
	e := c.Evidence
	if len(e.Path) > 4096 || hasControl(e.Path) || (e.Path != "" && strings.TrimSpace(e.Path) == "") {
		return fmt.Errorf("invalid journal path")
	}
	if e.FailureMode != "" && e.FailureMode != "limit" && e.FailureMode != "preserve_business" {
		return fmt.Errorf("failure_mode must be limit or preserve_business")
	}
	if e.MaxIndexEntries < 0 || e.MaxIndexEntries > 1000000 {
		return fmt.Errorf("max_index_entries must be 0..1000000")
	}
	if e.MaxRecordBytes < 0 || e.MaxRecordBytes > 1<<20 || (e.MaxRecordBytes > 0 && e.MaxRecordBytes < 1024) {
		return fmt.Errorf("max_record_bytes must be 0 or 1024..1048576")
	}
	if e.MaxFileBytes < 0 || e.MaxFileBytes > 1<<30 || (e.MaxFileBytes > 0 && e.MaxFileBytes < 4096) {
		return fmt.Errorf("max_file_bytes must be 0 or 4096..1073741824")
	}
	if e.MaxFileBytes > 0 && int64(e.MaxRecordBytes) > e.MaxFileBytes {
		return fmt.Errorf("record limit exceeds journal capacity")
	}
	for _, dir := range []string{c.FeedbackDir, c.PolicyStateDir, c.Audit.Dir, c.Subscribe.Dir} {
		if e.Path != "" && dir != "" {
			a, _ := filepath.Abs(e.Path)
			b, _ := filepath.Abs(dir)
			if strings.EqualFold(a, b) {
				return fmt.Errorf("journal path must be a separate file")
			}
		}
	}
	for _, s := range c.Sites {
		if s.Fusion != nil && s.Fusion.DecisionProfile == "normalized-v1" {
			if !evidenceIdentifier(s.ID) {
				return fmt.Errorf("normalized-v1 requires an ASCII site id (letters, digits, -_.:@), 1..128 bytes")
			}
			if e.Path == "" {
				return fmt.Errorf("normalized-v1 requires a persistent evidence.path")
			}
			if s.Dynamic || s.LinkCrypt {
				return fmt.Errorf("normalized-v1 does not allow legacy dynamic/link_crypt rewriting")
			}
		}
	}
	return nil
}

func evidenceIdentifier(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for _, prefix := range []string{"cookie:", "set-cookie:", "authorization:", "proxy-authorization:", "bearer:", "basic:"} {
		if strings.HasPrefix(strings.ToLower(s), prefix) {
			return false
		}
	}
	for _, c := range s {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("-_.:@", c) {
			continue
		}
		return false
	}
	return true
}
