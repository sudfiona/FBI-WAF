package rules

import (
	"strings"
	"testing"

	"fbiwaf/internal/tx"
)

func TestContainsWordByteContract(t *testing.T) {
	for _, tc := range []struct {
		name, input, target string
		want                bool
	}{
		{"exact", "token", "token", true},
		{"middle", "-token-", "token", true},
		{"letter left", "xtoken", "token", false},
		{"letter right", "tokenY", "token", false},
		{"both letters", "xtokenY", "token", false},
		{"digit boundaries", "1token9", "token", true},
		{"underscore boundaries", "_token_", "token", true},
		{"case sensitive", "TOKEN", "token", false},
		{"Unicode case", "Ä", "ä", false},
		{"Unicode boundaries", "中token文", "token", true},
		{"NUL boundaries", "\x00token\x00", "token", true},
		{"high byte boundaries", "\xfftoken\x80", "token", true},
		{"inside UTF8", "中", "\xb8", true},
		{"empty target", "abc", "", true},
		{"both empty", "", "", true},
		{"empty input", "", "abc", false},
		{"target longer", "ab", "abc", false},
		{"later valid", "xtoken token", "token", true},
		{"overlap valid", "a-- --", "--", true},
		{"overlapping later valid", "a.a.a.", "a.a.", true},
		{"overlap invalid", "a---b", "--", false},
		{"literal regex", "-.*-", ".*", true},
		{"literal regex absent", "-xx-", ".*", false},
		{"multiword", "-two words-", "two words", true},
		{"multiword letter", "-two wordsZ", "two words", false},
		{"target punctuation letter", "a.*", ".*", false},
		{"binary target", "-\xff\x00-", "\xff\x00", true},
		{"beyond regex prefix", strings.Repeat("x", 150000) + "-token-", "token", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, caps := New(Options{}).matchOp(OpSpec{Name: "containsword", Arg: tc.target}, tc.input, tx.New())
			if got != tc.want || len(caps) != 0 {
				t.Fatalf("input=%.60q target=%q got=%t caps=%q want=%t", tc.input, tc.target, got, caps, tc.want)
			}
		})
	}
}

func TestContainsWordRuntimeMacroAndNegation(t *testing.T) {
	e, tr := New(Options{}), tx.New()
	for _, name := range []string{"containsWord", "CONTAINSWORD", "containsword"} {
		for _, macro := range []string{"%{tx.target}", "%{TX:target}"} {
			op := parseOp("@" + name + " " + macro)
			tr.SetTX("target", "token")
			if got, _ := e.matchOp(op, macro, tr); got {
				t.Fatal("matched unexpanded macro literal")
			}
			for _, target := range []string{"token", "TOKEN", "", "absent"} {
				tr.SetTX("target", target)
				for _, negate := range []bool{false, true} {
					op.Negate = negate
					want := target == "token" || target == ""
					got, _, _, _ := e.testValues(tr, &Rule{Op: op}, []string{"_token_"}, VarSpec{Name: "ARGS"})
					if got != (want != negate) {
						t.Errorf("name=%s macro=%s target=%q negate=%t got=%t", name, macro, target, negate, got)
					}
					if got, _, _, _ := e.testValues(tr, &Rule{Op: op}, nil, VarSpec{Name: "ARGS"}); got {
						t.Fatal("missing candidate fabricated a match")
					}
				}
			}
		}
		engine := chainEngine(t, `SecAction "id:word-init,phase:2,pass,nolog,noscore,setvar:tx.target=token"
SecRule ARGS:q "@`+name+` %{TX:target}" "id:word-runtime,phase:2,deny,t:none"`)
		for _, input := range []string{"_token_", "xtokeny"} {
			current := tx.New()
			current.Args.Add("q", input, "get")
			engine.Evaluate(current, 2)
			if got := current.RuleID == "word-runtime"; got != (input == "_token_") {
				t.Errorf("parsed rule name=%s input=%q matched=%t", name, input, got)
			}
		}
	}
}
