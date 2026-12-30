package rules

import (
	"strings"
	"testing"

	"fbiwaf/internal/tx"
)

func TestEqDecimalPrefixInteger(t *testing.T) {
	e, tr := New(Options{}), tx.New()
	for _, tc := range []struct {
		name, input, arg string
		want             bool
	}{
		{"plain", "41", "41", true},
		{"leading zeros", "00041", "+41", true},
		{"decimal prefix", "41.9", "41", true},
		{"different decimal prefixes", "4.1e1", "41", false},
		{"exponent prefix", "41e9", "41", true},
		{"suffix", "41tail", "41", true},
		{"both prefixes", "41tail", "41more", true},
		{"invalid zero", "words", "0", true},
		{"different invalids", "first", "second", true},
		{"empty zero", "", "0", true},
		{"signed zero", "-0", "+0", true},
		{"sign without digits", "+", "0", true},
		{"infinity zero", "Inf", "0", true},
		{"nan zero", "NaN", "0", true},
		{"hex prefix", "0x29", "0", true},
		{"ascii whitespace", " \t\v\f\r\n-41rest", "-41", true},
		{"unicode whitespace", "\u00a041", "41", false},
		{"unicode whitespace zero", "\u00a041", "0", true},
		{"unicode digits", "４１", "0", true},
		{"max int32", "2147483647", "2147483647tail", true},
		{"min int32", "-2147483648", "-2147483648tail", true},
		{"positive overflow", "2147483648", "0", true},
		{"negative overflow", "-2147483649", "0", true},
		{"overflow target", "0", "2147483648", true},
		{"different overflows", "2147483648", "2147483649", true},
		{"overflow not valid boundary", "2147483648", "2147483647", false},
		{"long overflow", strings.Repeat("9", 10000), "0", true},
		{"many zeros valid", strings.Repeat("0", 10000) + "41", "41", true},
		{"embedded nul", "41\x00tail", "41", true},
		{"initial nul", "\x0041", "0", true},
		{"nonascii suffix", "41\xff", "41", true},
		{"invalid utf8", "\xff41", "0", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, caps := e.matchOp(OpSpec{Name: "eq", Arg: tc.arg}, tc.input, tr)
			if got != tc.want || caps != nil {
				t.Fatalf("eq input=%.80q len=%d arg=%.80q got=%t want=%t caps=%v", tc.input, len(tc.input), tc.arg, got, tc.want, caps)
			}
		})
	}
}

func TestEqRuntimeMacroAndNegation(t *testing.T) {
	e, tr := New(Options{}), tx.New()
	tr.SetTX("target", "41suffix")
	for _, arg := range []string{"%{tx.target}", "%{TX:target}"} {
		for _, negated := range []bool{false, true} {
			for _, input := range []string{"41.9", "42.0"} {
				r := &Rule{Op: OpSpec{Name: "eq", Arg: arg, Negate: negated}}
				got, caps, _, _ := e.testValues(tr, r, []string{input}, VarSpec{Name: "ARGS", Param: "x"})
				want := (input == "41.9") != negated
				if got != want || caps != nil {
					t.Fatalf("runtime eq arg=%s input=%s negated=%t got=%t want=%t", arg, input, negated, got, want)
				}
			}
		}
	}
	tr.SetTX("target", "42")
	if got, _ := e.matchOp(OpSpec{Name: "eq", Arg: "%{tx.target}"}, "42", tr); !got {
		t.Fatal("dynamic target retained stale value")
	}
	if got, _ := e.matchOp(OpSpec{Name: "eq", Arg: "%{tx.missing}"}, "0", tr); !got {
		t.Fatal("missing macro did not compare as zero")
	}
	if got, _, _, _ := e.testValues(tr, &Rule{Op: OpSpec{Name: "eq", Arg: "0", Negate: true}}, nil, VarSpec{Name: "ARGS"}); got {
		t.Fatal("missing argument fabricated an operand")
	}
}

func TestEqParsedEngineAndOrderedIsolation(t *testing.T) {
	for _, input := range []string{"41tail", "42tail"} {
		e := chainEngine(t, `SecAction "id:eq-init,phase:2,pass,nolog,noscore,setvar:tx.expected=41"
SecRule ARGS:token "@eq %{TX:expected}" "id:eq-runtime,phase:2,deny,t:none"`)
		tr := tx.New()
		tr.Args.Add("token", input, "get")
		e.Evaluate(tr, 2)
		if (tr.RuleID == "eq-runtime") != (input == "41tail") {
			t.Fatalf("parsed eq input=%q action=%s id=%s", input, tr.Action, tr.RuleID)
		}
	}
	e, tr := New(Options{}), tx.New()
	for _, tc := range []struct {
		op, input, arg string
		want           bool
	}{
		{"streq", "41tail", "41", false}, {"streq", "first", "second", false},
		{"lt", "4.1", "4.2", false}, {"le", "4.1", "4.1", true},
		{"gt", "4.9", "4.1", false}, {"ge", "4.1", "4.1", true},
		{"lt", "words", "1", true}, {"gt", "41tail", "1", true},
	} {
		if got, _ := e.matchOp(OpSpec{Name: tc.op, Arg: tc.arg}, tc.input, tr); got != tc.want {
			t.Errorf("control op=%s input=%q arg=%q got=%t want=%t", tc.op, tc.input, tc.arg, got, tc.want)
		}
	}
}
