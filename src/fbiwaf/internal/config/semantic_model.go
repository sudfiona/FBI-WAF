package config

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"path/filepath"
	"strings"
)

// SemanticModel names a released artifact and an operator-pinned trust anchor.
// The key embedded in the artifact is never a source of runtime trust.
type SemanticModel struct {
	Path             string `json:"path"`
	TrustedPublicKey string `json:"trusted_public_key"`
}

func (m SemanticModel) PublicKey() (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.Strict().DecodeString(m.TrustedPublicKey)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("trusted_public_key must be base64 Ed25519 public key (32 bytes)")
	}
	return ed25519.PublicKey(b), nil
}

func ValidateSemanticModels(models map[string]SemanticModel) error {
	for mode, m := range models {
		if mode != "low" && mode != "standard" && mode != "high" {
			return fmt.Errorf("semantic_models: unsupported mode %q", mode)
		}
		if strings.TrimSpace(m.Path) == "" || !filepath.IsAbs(m.Path) || len(m.Path) > 4096 || hasControl(m.Path) {
			return fmt.Errorf("semantic_models.%s.path: absolute path without control characters required", mode)
		}
		if _, err := m.PublicKey(); err != nil {
			return fmt.Errorf("semantic_models.%s: %w", mode, err)
		}
	}
	return nil
}
