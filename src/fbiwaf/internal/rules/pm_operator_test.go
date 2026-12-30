package rules

import (
	"testing"

	"fbiwaf/internal/tx"
)

func TestPMLiteralContracts(t *testing.T) {
	for _, tc := range []struct {
		name, arg, input string
		want             bool
	}{
		{"substring", "cat", "concatenate", true},
		{"ascii fold", "Cat", "xxCATxx", true},
		{"literal star", "a*b", "axxb", false},
		{"literal star hit", "a*b", "xa*by", true},
		{"literal question", "a?b", "xa?by", true},
		{"bang", "!token", "x!TOKENx", true},
		{"tabs", "cat\tdog", "xdogx", true},
		{"empty list", "", "abc", false},
		{"whitespace list", " \t\n\v\f\r", "abc", false},
		{"empty candidate", "cat", "", false},
		{"unicode not folded", "k", "K", false},
		{"unicode exact", "防护", "系统防护中", true},
		{"unicode whitespace literal", "a\u00a0b", "a", false},
		{"hex", "|436174|", "xCATx", true},
		{"nul", "|0061|", "x\x00Ay", true},
		{"high byte", "|ff|", "x\xffy", true},
		{"decoded whitespace splits", "cat|09|dog", "xdogx", true},
		{"invalid hex fallback", "|gg|", "x|GG|y", true},
		{"unsupported escape fallback", `a\qb`, `xa\qby`, true},
		{"supported escape", `a\:b`, "xa:by", true},
		{"backslash", `a\\b`, `xa\by`, true},
		{"odd nibble", "|414|", "A", true},
		{"unclosed hex", "|4142", "ab", true},
		{"trailing escape", "ab\\", "ab", true},
		{"literal macro", "%{tx.target}", "%{TX.target}", true},
		{"macro not expanded", "%{tx.target}", "cat", false},
		{"failure suffix", "abcd bc", "abc", true},
		{"failure retry", "aab", "aaaab", true},
		{"overlap", "he hers his she", "ushers", true},
		{"overlap negative", "abcd bcde", "abce", false},
		{"duplicate", "cat CAT cat", "concatenate", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, tr := New(Options{}), tx.New()
			tr.SetTX("target", "cat")
			got, _ := e.matchOp(OpSpec{Name: "pm", Arg: tc.arg}, tc.input, tr)
			if got != tc.want {
				t.Errorf("arg=%q input=%q got=%t want=%t", tc.arg, tc.input, got, tc.want)
			}
		})
	}
}

func TestPMParsedNegationAndMissingCandidates(t *testing.T) {
	for _, name := range []string{"pm", "PM", "Pm"} {
		for _, neg := range []string{"", "!"} {
			op := parseOp(neg + "@" + name + " cat|09|dog")
			for _, input := range []string{"concatenate", "DOG", "absent", ""} {
				got, _, _, _ := New(Options{}).testValues(tx.New(), &Rule{Op: op}, []string{input}, VarSpec{Name: "ARGS"})
				want := (input == "concatenate" || input == "DOG") != (neg == "!")
				if got != want {
					t.Errorf("%s%s input=%q got=%t want=%t", neg, name, input, got, want)
				}
			}
			if got, _, _, _ := New(Options{}).testValues(tx.New(), &Rule{Op: op}, nil, VarSpec{Name: "ARGS"}); got {
				t.Fatal("missing candidate matched")
			}
		}
	}
}

func TestPMPreservesRuleTokenEscapes(t *testing.T) {
	for _, tc := range []struct{ rule, input string }{
		{`SecRule ARGS:x "@pm a\"b" "id:pm-quote,phase:2,deny,t:none"`, `a"b`},
		{`SecRule ARGS:x "@pm a\\b" "id:pm-quote,phase:2,deny,t:none"`, `a\b`},
		{`SecRule ARGS:x "@pm a\'b" "id:pm-quote,phase:2,deny,t:none"`, `a\'b`},
		{`SecRule ARGS:x "@pm |414| " "id:pm-quote,phase:2,deny,t:none"`, "a"},
	} {
		e := chainEngine(t, tc.rule)
		tr := tx.New()
		tr.Args.Add("x", tc.input, "get")
		e.Evaluate(tr, 2)
		if tr.RuleID != "pm-quote" {
			t.Errorf("rule=%s input=%q did not match", tc.rule, tc.input)
		}
	}
}
