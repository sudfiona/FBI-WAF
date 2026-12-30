package semantic

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHotLoadSemanticPacksLifecycle(t *testing.T) {
	t.Cleanup(ClearPacks)
	ClearPacks()

	payload := "safe-prefix __custom_zero_day_gadget__(42)"
	benign := "normal chinese business text 正常下单请求"

	// 1. Before loading pack: zero findings for novel gadget
	if got := AnalyzeText(payload, nil); len(got) != 0 {
		t.Fatalf("expected 0 findings before pack load, got %+v", got)
	}

	// 2. Load pack from disk (closes G1 acceptance criteria)
	dir := t.TempDir()
	packPath := filepath.Join(dir, "semantic-99-custom.json")
	content := `{
		"name": "semantic-99-custom",
		"version": "2026.12.27",
		"families": [
			{
				"id": "custom_rce_gadget",
				"module_id": "rce",
				"severity": "CRITICAL",
				"score": 9,
				"message": "命中热加载外部语义零日特征",
				"markers": ["__custom_zero_day_gadget__"],
				"patterns": ["__custom_zero_day_gadget__\\s*\\(\\d+\\)"]
			}
		]
	}`
	if err := os.WriteFile(packPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	infos, err := LoadPacksDir(dir)
	if err != nil {
		t.Fatalf("LoadPacksDir failed: %v", err)
	}
	if len(infos) != 1 || infos[0].Name != "semantic-99-custom" {
		t.Fatalf("unexpected pack infos: %+v", infos)
	}

	// 3. Positive sample hits, benign sample produces 0 findings
	posHits := AnalyzeText(payload, nil)
	if len(posHits) == 0 {
		t.Fatal("expected positive hit after loading semantic pack")
	}
	if posHits[0].Type != "rce" || posHits[0].Score != 9 {
		t.Fatalf("unexpected finding: %+v", posHits[0])
	}
	if negHits := AnalyzeText(benign, nil); len(negHits) != 0 {
		t.Fatalf("expected 0 findings for benign text, got %+v", negHits)
	}

	// 4. Clearing pack returns positive sample to 0 findings
	ClearPacks()
	if got := AnalyzeText(payload, nil); len(got) != 0 {
		t.Fatalf("expected 0 findings after clearing pack, got %+v", got)
	}
}
