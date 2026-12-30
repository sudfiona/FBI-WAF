package config

import (
	"encoding/base64"
	"path/filepath"
	"strings"
	"testing"
)

func TestSemanticModelConfigValidation(t *testing.T) {
	good := SemanticModel{Path: filepath.Join(t.TempDir(), "model.json"), TrustedPublicKey: base64.StdEncoding.EncodeToString(make([]byte, 32))}
	if err := ValidateSemanticModels(nil); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"low", "standard", "high"} {
		if err := ValidateSemanticModels(map[string]SemanticModel{mode: good}); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		mode string
		spec SemanticModel
	}{
		{"auto", good},
		{"low", SemanticModel{Path: "relative.json", TrustedPublicKey: good.TrustedPublicKey}},
		{"low", SemanticModel{Path: good.Path}},
		{"low", SemanticModel{Path: good.Path, TrustedPublicKey: "not-base64"}},
		{"low", SemanticModel{Path: good.Path, TrustedPublicKey: base64.StdEncoding.EncodeToString(make([]byte, 31))}},
	} {
		if err := ValidateSemanticModels(map[string]SemanticModel{tc.mode: tc.spec}); err == nil {
			t.Fatalf("accepted %+v", tc)
		}
	}
	c := baseConfig()
	c.SemanticModels = map[string]SemanticModel{"auto": good}
	if err := Validate(c); err == nil || !strings.Contains(err.Error(), "semantic_models") {
		t.Fatal(err)
	}
}
