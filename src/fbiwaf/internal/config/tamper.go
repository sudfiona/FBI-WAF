package config

import (
	"fmt"
	"path"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ValidateTamperGlobs defines portable URL-path patterns, independent of the
// host filesystem. Matching uses path.Match on the decoded URL.Path, without
// query, case folding, path cleaning, or a second percent decoding pass.
func ValidateTamperGlobs(patterns []string) error {
	if len(patterns) > 64 {
		return fmt.Errorf("tamper_glob: at most 64 patterns")
	}
	for i, pattern := range patterns {
		if len(pattern) == 0 || len(pattern) > 1024 || pattern[0] != '/' || !utf8.ValidString(pattern) || strings.ContainsAny(pattern, "\\#") || strings.Contains(pattern, "**") {
			return fmt.Errorf("tamper_glob[%d]: require an absolute URL-path pattern (max 1024 bytes), without backslash, fragment or recursive **", i)
		}
		for _, r := range pattern {
			if unicode.IsControl(r) {
				return fmt.Errorf("tamper_glob[%d]: control character", i)
			}
		}
		for _, segment := range strings.Split(pattern, "/") {
			if segment == "." || segment == ".." {
				return fmt.Errorf("tamper_glob[%d]: dot segment", i)
			}
		}
		if _, err := path.Match(pattern, ""); err != nil {
			return fmt.Errorf("tamper_glob[%d]: malformed URL-path pattern", i)
		}
	}
	return nil
}

// TamperPathInScope preserves the legacy all-eligible-paths behavior when no
// patterns are configured. Invalid programmatically constructed patterns never
// panic; configuration entry points reject them before publishing a snapshot.
func TamperPathInScope(patterns []string, requestPath string) bool {
	if len(patterns) == 0 {
		return true
	}
	for _, pattern := range patterns {
		if matched, err := path.Match(pattern, requestPath); err == nil && matched {
			return true
		}
	}
	return false
}
