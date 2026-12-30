package rules

import (
	"strings"
	"testing"

	"fbiwaf/internal/tx"
)

func TestStrmatchLiteralBytes(t *testing.T) {
	for _, tc := range []struct {
		name, input, target string
		want                bool
	}{
		{"star-is-literal", "prefixsuffix", "prefix*suffix", false},
		{"star-present", "xprefix*suffixy", "prefix*suffix", true},
		{"question-is-literal", "token", "t?ken", false},
		{"question-present", "xt?keny", "t?ken", true},
		{"regex-literal", "a[.]+b", "[.]+", true},
		{"case-sensitive", "TOKEN", "token", false},
		{"substring", "pretokenpost", "token", true},
		{"empty-input", "", "x", false},
		{"empty-target", "abc", "", true},
		{"both-empty", "", "", true},
		{"nul", "a\x00b", "\x00", true},
		{"invalid-utf8", "a\xffb", "\xff", true},
		{"distinct-invalid-bytes", "\xfe", "\xff", false},
		{"utf8-fragment", "中文", "\xb8\xad", true},
		{"newline", "a\nb", "a\nb", true},
		{"long-tail", strings.Repeat("x", 256<<10) + "needle", "needle", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, captures := New(Options{}).matchOp(OpSpec{Name: "strmatch", Arg: tc.target}, tc.input, tx.New())
			if got != tc.want || captures != nil {
				t.Fatalf("input=%q target=%q got=%t captures=%q want=%t", tc.input, tc.target, got, captures, tc.want)
			}
		})
	}
}

func TestStrmatchRuntimeMacroAndNegation(t *testing.T) {
	e := New(Options{})
	tr := tx.New()
	tr.SetTX("target", "a*b")
	for _, target := range []string{"%{tx.target}", "%{TX:target}"} {
		for _, input := range []string{"xa*by", "axb", target} {
			got, _ := e.matchOp(OpSpec{Name: "strmatch", Arg: target}, input, tr)
			if got != (input == "xa*by") {
				t.Fatalf("target=%q input=%q got=%t", target, input, got)
			}
		}
	}
	tr.SetTX("target", "%{tx.nested}")
	tr.SetTX("nested", "secret")
	if got, _ := e.matchOp(OpSpec{Name: "strmatch", Arg: "%{tx.target}"}, "secret", tr); got {
		t.Fatal("macro recursively expanded")
	}
	if got, _ := e.matchOp(OpSpec{Name: "strmatch", Arg: "%{tx.target}"}, "x%{tx.nested}y", tr); !got {
		t.Fatal("single macro expansion lost literal value")
	}
	for _, negated := range []bool{false, true} {
		for _, input := range []string{"literal*", "literalx"} {
			operator := "@strMatch literal*"
			if negated {
				operator = "!" + operator
			}
			engine := chainEngine(t, `SecRule ARGS:q "`+operator+`" "id:strmatch,phase:2,deny,t:none"`)
			current := tx.New()
			current.Args.Add("q", input, "get")
			engine.Evaluate(current, 2)
			if (current.RuleID == "strmatch") != ((input == "literal*") != negated) {
				t.Fatalf("input=%q negated=%t id=%s", input, negated, current.RuleID)
			}
			missing := tx.New()
			engine.Evaluate(missing, 2)
			if len(missing.Findings()) != 0 {
				t.Fatal("missing input fabricated a match")
			}
		}
	}
}
