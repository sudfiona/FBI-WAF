package rules

import (
	"strings"
	"testing"

	"fbiwaf/internal/tx"
)

func TestStringPositionByteContracts(t *testing.T) {
	for _, tc := range []struct {
		name, input, target    string
		contains, begins, ends bool
	}{
		{"exact", "token", "token", true, true, true},
		{"prefix", "token-tail", "token", true, true, false},
		{"suffix", "head-token", "token", true, false, true},
		{"middle", "head-token-tail", "token", true, false, false},
		{"case", "TOKEN", "token", false, false, false},
		{"case inverse", "token", "TOKEN", false, false, false},
		{"literal punctuation", "a.*b", ".*", true, false, false},
		{"space", " token ", "token", true, false, false},
		{"target space", "token", " token ", false, false, false},
		{"empty target", "abc", "", true, true, true},
		{"both empty", "", "", true, true, true},
		{"empty input", "", "abc", false, false, false},
		{"target longer", "ab", "abc", false, false, false},
		{"unicode", "防护系统", "护", true, false, false},
		{"unicode case", "Ä", "ä", false, false, false},
		{"unicode normalization", "é", "e\u0301", false, false, false},
		{"nul prefix", "\x00abc", "\x00a", true, true, false},
		{"nul suffix", "abc\x00", "c\x00", true, false, true},
		{"binary", "\xffabc\x80", "\xffa", true, true, false},
		{"binary suffix", "\xffabc\x80", "c\x80", true, false, true},
		{"long suffix", strings.Repeat("x", 150000) + "token", "token", true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, tr := New(Options{}), tx.New()
			for _, op := range []struct {
				name string
				want bool
			}{
				{"contains", tc.contains}, {"beginswith", tc.begins}, {"endswith", tc.ends},
			} {
				got, _ := e.matchOp(OpSpec{Name: op.name, Arg: tc.target}, tc.input, tr)
				if got != op.want {
					t.Errorf("%s input=%.60q target=%q got=%t want=%t", op.name, tc.input, tc.target, got, op.want)
				}
			}
		})
	}
}

func TestStringPositionRuntimeTargetsAndParsedNames(t *testing.T) {
	e, tr := New(Options{}), tx.New()
	for _, name := range []string{"contains", "beginsWith", "endsWith", "CONTAINS", "BEGINSWITH", "ENDSWITH"} {
		for _, macro := range []string{"%{tx.target}", "%{TX:target}"} {
			op := parseOp("@" + name + " " + macro)
			tr.SetTX("target", "token")
			if got, _ := e.matchOp(op, macro, tr); got {
				t.Errorf("%s matched literal unexpanded macro %q", name, macro)
			}
			for _, target := range []string{"token", "TOKEN", "", "absent"} {
				tr.SetTX("target", target)
				for _, negate := range []bool{false, true} {
					op.Negate = negate
					want := target == "token" || target == ""
					got, _, _, _ := e.testValues(tr, &Rule{Op: op}, []string{"token"}, VarSpec{Name: "ARGS"})
					if got != (want != negate) {
						t.Errorf("name=%s macro=%s target=%q neg=%t got=%t", name, macro, target, negate, got)
					}
				}
			}
			if got, _, _, _ := e.testValues(tr, &Rule{Op: op}, nil, VarSpec{Name: "ARGS"}); got {
				t.Fatal("absent candidate fabricated a match")
			}
		}
		engine := chainEngine(t, `SecAction "id:position-init,phase:2,pass,nolog,noscore,setvar:tx.target=token"
SecRule ARGS:token "@`+name+` %{TX:target}" "id:position-runtime,phase:2,deny,t:none"`)
		current := tx.New()
		current.Args.Add("token", "token", "get")
		engine.Evaluate(current, 2)
		if current.RuleID != "position-runtime" {
			t.Errorf("parsed %s rule lost runtime target", name)
		}
	}
}
