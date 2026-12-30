package config

import (
	"fmt"
	"path/filepath"
	"strings"
)

func ValidatePolicyState(c *Config) error {
	if c.PolicyStateDir == "" {
		return nil
	}
	if strings.TrimSpace(c.PolicyStateDir) == "" || len(c.PolicyStateDir) > 4096 || hasControl(c.PolicyStateDir) {
		return fmt.Errorf("invalid directory path")
	}
	if c.PolicySync.Enabled {
		return fmt.Errorf("controller state and remote policy subscription cannot be enabled together")
	}
	if c.FeedbackDir != "" {
		a, _ := filepath.Abs(c.FeedbackDir)
		b, _ := filepath.Abs(c.PolicyStateDir)
		if strings.EqualFold(a, b) {
			return fmt.Errorf("policy and feedback require separate private directories")
		}
	}
	return nil
}
