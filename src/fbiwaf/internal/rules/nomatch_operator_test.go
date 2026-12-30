package rules

import (
	"strings"
	"testing"

	"fbiwaf/internal/tx"
)

func TestNoMatchAlwaysFalse(t *testing.T) {
	for _, name := range []string{"noMatch", "nomatch", "NOMATCH", "NoMaTcH"} {
		for _, arg := range []string{"", "token", "%{TX:needle}", "*?[]", "\x00\xff"} {
			op := parseOp("@" + name + " " + arg)
			tr := tx.New()
			tr.SetTX("needle", "token")
			for _, input := range []string{"", "token", "pretokenpost", "%{TX:needle}", "\x00\xff", strings.Repeat("x", 256<<10)} {
				matched, captures := New(Options{}).matchOp(op, input, tr)
				if matched || captures != nil {
					t.Errorf("name=%q arg=%q input_length=%d got=%t captures=%q", name, arg, len(input), matched, captures)
				}
			}
		}
	}
}

func TestNoMatchParsedNegationMissingAndSideEffects(t *testing.T) {
	for _, negated := range []bool{false, true} {
		operator := "@noMatch"
		if negated {
			operator = "!" + operator
		}
		engine := chainEngine(t, `SecRule ARGS:q "`+operator+`" "id:nomatch-guard,phase:2,t:none,deny,setvar:tx.touched=1"`)
		for _, present := range []bool{false, true} {
			for _, input := range []string{"", "token", "\x00\xff"} {
				tr := tx.New()
				if present {
					tr.Args.Add("q", input, "get")
				}
				engine.Evaluate(tr, 2)
				want := negated && present
				if (tr.RuleID == "nomatch-guard") != want || (tr.GetTX("touched") == "1") != want || len(tr.Findings()) != noMatchBoolCount(want) {
					t.Errorf("negated=%t present=%t input=%q id=%q touched=%q findings=%d", negated, present, input, tr.RuleID, tr.GetTX("touched"), len(tr.Findings()))
				}
			}
		}
	}
}

func noMatchBoolCount(v bool) int {
	if v {
		return 1
	}
	return 0
}
