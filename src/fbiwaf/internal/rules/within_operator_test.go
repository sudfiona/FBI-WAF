package rules

import (
	"strings"
	"testing"

	"fbiwaf/internal/tx"
)

func TestWithinByteSubstring(t *testing.T) {
	e, tr := New(Options{}), tx.New()
	for _, tc := range []struct {
		name, input, target string
		want                bool
	}{
		{"exact", "TRACE", "TRACE TRACK", true},
		{"substring", "RAC", "TRACE TRACK", true},
		{"across spaces", "CE TR", "TRACE TRACK", true},
		{"case sensitive", "trace", "TRACE TRACK", false},
		{"no trim", " TRACE ", "TRACE", false},
		{"whitespace substring", " ", "TRACE TRACK", true},
		{"empty input", "", "TRACE", true},
		{"both empty", "", "", true},
		{"empty target", "a", "", false},
		{"reverse direction", "abcdef", "bcd", false},
		{"unicode case", "ä", "Ä", false},
		{"unicode substring", "护", "防护系统", true},
		{"unicode normalization", "e\u0301", "é", false},
		{"nonascii whitespace not trim", "\u00a0abc", "abc", false},
		{"nul", "b\x00c", "ab\x00cd", true},
		{"binary", "\xff\x80", "a\xff\x80z", true},
		{"binary differs", "\xff\x81", "a\xff\x80z", false},
		{"long suffix", "needle", strings.Repeat("a", 1200000) + "needle", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, caps := e.matchOp(OpSpec{Name: "within", Arg: tc.target}, tc.input, tr)
			if got != tc.want || caps != nil {
				t.Fatalf("input=%.80q target=%.80q got=%t want=%t", tc.input, tc.target, got, tc.want)
			}
		})
	}
}

func TestWithinMacrosNegationAndParsed(t *testing.T) {
	e, tr := New(Options{}), tx.New()
	tr.SetTX("target", "prefix-VALUE-suffix")
	for _, macro := range []string{"%{tx.target}", "%{TX:target}"} {
		for _, input := range []string{"VALUE", "value", "%{tx.target}", ""} {
			want := input == "VALUE" || input == ""
			for _, negate := range []bool{false, true} {
				got, _, _, _ := e.testValues(tr, &Rule{Op: OpSpec{Name: "within", Arg: macro, Negate: negate}}, []string{input}, VarSpec{Name: "ARGS"})
				if got != (want != negate) {
					t.Fatalf("macro=%s input=%q negate=%t got=%t", macro, input, negate, got)
				}
			}
		}
	}
	tr.SetTX("target", "changed")
	if got, _ := e.matchOp(OpSpec{Name: "within", Arg: "%{tx.target}"}, "VALUE", tr); got {
		t.Fatal("stale macro target")
	}
	if got, _ := e.matchOp(OpSpec{Name: "within", Arg: "%{tx.missing}"}, "", tr); !got {
		t.Fatal("empty input should match missing target")
	}
	if got, _, _, _ := e.testValues(tr, &Rule{Op: OpSpec{Name: "within", Arg: "abc", Negate: true}}, nil, VarSpec{Name: "ARGS"}); got {
		t.Fatal("absent value fabricated input")
	}
	for _, input := range []string{"VALUE", "value"} {
		engine := chainEngine(t, `SecAction "id:within-init,phase:2,pass,nolog,noscore,setvar:tx.expected=prefix-VALUE-suffix"
SecRule ARGS:token "@within %{TX:expected}" "id:within-runtime,phase:2,deny,t:none"`)
		current := tx.New()
		current.Args.Add("token", input, "get")
		engine.Evaluate(current, 2)
		if (current.RuleID == "within-runtime") != (input == "VALUE") {
			t.Fatalf("parsed input=%s id=%s", input, current.RuleID)
		}
	}
}
