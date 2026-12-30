package rules

import (
	"os"
	"path/filepath"
	"testing"

	"fbiwaf/internal/tx"
)

func TestPhraseFileLoadsWholeLiteralLines(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "phrases.txt"), []byte("# comment\r\n\r\nalpha beta\r\na.*b\n!literal\n|4142|\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, operator := range []string{"pmFromFile", "pmf"} {
		rs, errs := ParseFile(filepath.Join(dir, "rules.conf"), `SecRule ARGS:q "@`+operator+` phrases.txt" "id:file,phase:2,deny"`)
		if len(errs) != 0 || len(rs) != 1 {
			t.Fatalf("op=%s errors=%v", operator, errs)
		}
		for _, tc := range []struct {
			value string
			want  bool
		}{{"xxALPHA BETAyy", true}, {"alpha", false}, {"xa.*by", true}, {"axxb", false}, {"!LITERAL", true}, {"|4142|", true}, {"AB", false}, {"phrases.txt", false}, {"", false}} {
			hit, caps := New(Options{}).matchOp(rs[0].Op, tc.value, tx.New())
			if hit != tc.want || caps != nil {
				t.Errorf("op=%s value=%q hit=%t caps=%q", operator, tc.value, hit, caps)
			}
		}
	}
}

func TestPhraseFileRejectsMissingAndEscapingResources(t *testing.T) {
	dir := t.TempDir()
	for _, arg := range []string{"", "missing.txt", "../outside.txt", "https://example.test/data", filepath.Join(dir, "absolute.txt"), "."} {
		rs, errs := ParseFile(filepath.Join(dir, "rules.conf"), `SecRule ARGS:q "@pmFromFile `+arg+`" "id:file,phase:2,deny,chain"`+"\n"+`SecRule ARGS:q "@contains A" "setvar:tx.leak=1"`+"\n"+`SecRule ARGS:q "@streq A" "id:guard,phase:2,deny"`)
		if len(errs) != 1 || len(rs) != 1 || findAction(rs[0].Actions, "id").Arg != "guard" {
			t.Errorf("arg=%q rules=%d errors=%v", arg, len(rs), errs)
		}
	}
}
