package rules

import (
	"strings"
	"testing"

	"fbiwaf/internal/tx"
)

func TestOrderedDecimalPrefix(t *testing.T) {
	e, tr := New(Options{}), tx.New()
	for _, tc := range []struct {
		name, input, target string
		order               int
	}{
		{"equal", "41", "41", 0},
		{"decimal ignores fraction", "41.9", "41.1", 0},
		{"exponent reads prefix", "4.1e1", "40", -1},
		{"suffix", "41tail", "40more", 1},
		{"invalid zero", "invalid", "0", 0},
		{"empty zero", "", "0", 0},
		{"infinity zero", "Inf", "1", -1},
		{"nan zero", "NaN", "-1", 1},
		{"hex decimal prefix", "0x29", "1", -1},
		{"ascii whitespace", " \t\n\v\f\r-0041tail", "-40", -1},
		{"unicode whitespace zero", "\u00a041", "1", -1},
		{"unicode digits zero", "４１", "0", 0},
		{"nul terminates", "41\x00more", "40", 1},
		{"nul starts", "\x0041", "0", 0},
		{"sign without digits", "+", "0", 0},
		{"negative zero", "-0", "+0", 0},
		{"double precision boundary", "9007199254740993", "9007199254740992", 1},
		{"max", "9223372036854775807", "9223372036854775806", 1},
		{"min", "-9223372036854775808", "-9223372036854775807", -1},
		{"positive overflow saturation", "9223372036854775808", "9223372036854775807", 0},
		{"negative overflow saturation", "-9223372036854775809", "-9223372036854775808", 0},
		{"overflow target", "9223372036854775806", "9999999999999999999999", -1},
		{"long positive overflow", strings.Repeat("9", 10000), "9223372036854775807", 0},
		{"long negative overflow", "-" + strings.Repeat("9", 10000), "-9223372036854775808", 0},
		{"long zeros", strings.Repeat("0", 10000) + "41", "41", 0},
		{"invalid utf8 zero", "\xff41", "0", 0},
		{"invalid utf8 suffix", "41\xff", "41", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, op := range []string{"lt", "le", "gt", "ge"} {
				want := (op == "lt" && tc.order < 0) || (op == "le" && tc.order <= 0) || (op == "gt" && tc.order > 0) || (op == "ge" && tc.order >= 0)
				got, caps := e.matchOp(OpSpec{Name: op, Arg: tc.target}, tc.input, tr)
				if got != want || caps != nil {
					t.Errorf("op=%s input=%.80q target=%.80q got=%t want=%t", op, tc.input, tc.target, got, want)
				}
			}
		})
	}
}

func TestOrderedMacrosNegationAndIsolation(t *testing.T) {
	e, tr := New(Options{}), tx.New()
	for _, op := range []string{"lt", "le", "gt", "ge"} {
		tr.SetTX("target", "41tail")
		for _, macro := range []string{"%{tx.target}", "%{TX:target}"} {
			for _, input := range []string{"40tail", "41tail", "42tail"} {
				want := (op == "lt" && input == "40tail") || (op == "le" && input != "42tail") || (op == "gt" && input == "42tail") || (op == "ge" && input != "40tail")
				for _, negated := range []bool{false, true} {
					got, _, _, _ := e.testValues(tr, &Rule{Op: OpSpec{Name: op, Arg: macro, Negate: negated}}, []string{input}, VarSpec{Name: "ARGS", Param: "x"})
					if got != (want != negated) {
						t.Fatalf("macro op=%s input=%s negated=%t got=%t", op, input, negated, got)
					}
				}
			}
		}
		if got, _, _, _ := e.testValues(tr, &Rule{Op: OpSpec{Name: op, Arg: "0", Negate: true}}, nil, VarSpec{Name: "ARGS"}); got {
			t.Fatal("negated missing field fabricated operand")
		}
	}
	tr.SetTX("target", "42")
	if got, _ := e.matchOp(OpSpec{Name: "ge", Arg: "%{tx.target}"}, "41", tr); got {
		t.Fatal("dynamic macro retained stale target")
	}
	if got, _ := e.matchOp(OpSpec{Name: "ge", Arg: "%{tx.missing}"}, "0", tr); !got {
		t.Fatal("missing macro did not convert to zero")
	}
	if got, _ := e.matchOp(OpSpec{Name: "eq", Arg: "0"}, "2147483648", tr); !got {
		t.Fatal("eq lost separate int32 overflow-to-zero contract")
	}
	if got, _ := e.matchOp(OpSpec{Name: "streq", Arg: "41"}, "41tail", tr); got {
		t.Fatal("streq gained integer prefix semantics")
	}
	for _, input := range []string{"42tail", "40tail"} {
		engine := chainEngine(t, `SecAction "id:ordered-init,phase:2,pass,nolog,noscore,setvar:tx.threshold=41"
SecRule ARGS:token "@gt %{TX:threshold}" "id:ordered-runtime,phase:2,deny,t:none"`)
		current := tx.New()
		current.Args.Add("token", input, "get")
		engine.Evaluate(current, 2)
		if (current.RuleID == "ordered-runtime") != (input == "42tail") {
			t.Fatalf("parsed ordered input=%s id=%s", input, current.RuleID)
		}
	}
}
