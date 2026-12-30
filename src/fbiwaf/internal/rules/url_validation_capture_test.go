package rules

import (
	"strconv"
	"testing"

	"fbiwaf/internal/tx"
)

func TestURLValidationDoesNotReturnCaptures(t *testing.T) {
	for _, tc := range []struct {
		input   string
		invalid bool
	}{
		{"", false}, {"plain+text", false}, {"%00%aF%FF", false},
		{"%", true}, {"%A", true}, {"%GG", true}, {"a%00%Z1", true},
		{"%25GG", false}, {"%+1", true}, {"\x00\xff%GG", true},
	} {
		matched, captures := New(Options{}).matchOp(parseOp("@validateUrlEncoding"), tc.input, tx.New())
		if matched != tc.invalid || captures != nil {
			t.Errorf("input=%q invalid=%t captures=%q want_invalid=%t no captures", tc.input, matched, captures, tc.invalid)
		}
	}
}

func TestURLValidationCaptureCannotFeedFollowupRule(t *testing.T) {
	for _, detect := range []bool{false, true} {
		for _, input := range []string{"%GG", "%", "prefix%Z0suffix"} {
			engine := chainEngine(t, `SecRule ARGS:q "@validateUrlEncoding" "id:url-validator,phase:2,t:none,pass,noscore,capture"
SecRule TX:0 "@streq `+input+`" "id:unexpected-capture,phase:2,deny"`)
			tr := tx.New()
			tr.Args.Add("q", input, "get")
			for i := 0; i < 10; i++ {
				tr.SetTX(strconv.Itoa(i), "old")
				tr.SetTX("tx."+strconv.Itoa(i), "old")
			}
			if detect {
				engine.Detect(tr, 2, nil)
			} else {
				engine.Evaluate(tr, 2)
			}
			if tr.Action == "deny" || tr.RuleID == "unexpected-capture" || len(tr.Findings()) != 1 || tr.Score != 0 {
				t.Errorf("detect=%t input=%q action=%q rule=%q findings=%d score=%d", detect, input, tr.Action, tr.RuleID, len(tr.Findings()), tr.Score)
			}
			for i := 0; i < 10; i++ {
				if tr.GetTX(strconv.Itoa(i)) != "" || tr.GetTX("tx."+strconv.Itoa(i)) != "" {
					t.Errorf("detect=%t input=%q unexpected capture slot %d", detect, input, i)
				}
			}
		}
	}
}
