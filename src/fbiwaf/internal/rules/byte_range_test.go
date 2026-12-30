package rules

import (
	"fmt"
	"strings"
	"testing"

	"fbiwaf/internal/tx"
)

func TestByteRangeRejectsInvalidConfiguration(t *testing.T) {
	for _, arg := range []string{"", "bad", "65,bad", "65,", ",65", "65,,66", "256", "0-256", "66-65", "-1", "+65", "65x", "0-1-2", "65 66", "65,\u00a066", "\u00a065", "65\u00a0", "%{tx.allowed}"} {
		for _, neg := range []string{"", "!"} {
			rs, errs := ParseFile("invalid.conf", fmt.Sprintf(`SecRule ARGS:q "%s@validateByteRange %s" "id:invalid,phase:2,deny"`, neg, arg))
			if len(rs) != 0 || len(errs) != 1 || !strings.Contains(errs[0].Error(), "invalid.conf:1:") {
				t.Errorf("arg=%q neg=%q rules=%d errors=%v", arg, neg, len(rs), errs)
			}
		}
	}
}

func TestByteRangeASCIIArgumentSeparator(t *testing.T) {
	for _, separator := range []string{" ", "\t", "\r", "\v", "\f"} {
		op := parseOp("@validateByteRange" + separator + "65-67")
		hit, _ := New(Options{}).matchOp(op, "ABC", tx.New())
		if op.Name != "validatebyterange" || op.byteRangeErr != nil || op.bytes == nil || hit {
			t.Errorf("separator=%q op=%+v hit=%t", separator, op, hit)
		}
	}
}

func TestByteRangeInvalidChildDiscardsWholeChain(t *testing.T) {
	for _, source := range []string{
		`SecRule ARGS:q "@streq A" "id:starter,phase:2,deny,chain,setvar:tx.leak=1"
SecRule ARGS:q "@validateByteRange 65,bad" "capture"`,
		`SecRule ARGS:q "@validateByteRange 65,bad" "id:starter,phase:2,deny,chain,setvar:tx.leak=1"
SecRule ARGS:q "@streq A" "chain"
SecRule ARGS:q "@streq A" "pass"`,
		`SecRule ARGS:q "@validateByteRange 65,bad" "id:starter,phase:2,deny,chain,setvar:tx.leak=1"
SecRule ARGS:q "@streq A"`,
	} {
		engine := New(Options{})
		engine.Load(map[string]string{"invalid-chain.conf": source + "\n" + `SecRule ARGS:q "@streq A" "id:guard,phase:2,deny"`})
		if stats := engine.Stats(); len(stats.Errors) == 0 || stats.Rules != 1 {
			t.Fatalf("stats=%+v", stats)
		}
		tr := tx.New()
		tr.Args.Add("q", "A", "get")
		engine.Evaluate(tr, 2)
		if tr.RuleID != "guard" || tr.GetTX("leak") != "" {
			t.Fatalf("broken chain executed: rule=%s tx=%v", tr.RuleID, tr.TX)
		}
	}
}

func TestByteRangeValidByteSemantics(t *testing.T) {
	for _, tc := range []struct {
		arg, value string
		hit        bool
	}{
		{"0-255", "\x00\xff中文", false}, {"65", "A", false}, {"65", "B", true},
		{"65", "", false}, {"0,65-67,255", "\x00ABC\xff", false}, {"0,65-67,255", "ABCD", true},
		{" 000, 065 - 067 , 255 ", "\x00ABC\xff", false}, {"128-255", "中文", false},
		{"128-255", "A中文", true},
	} {
		engine := New(Options{})
		for _, op := range []OpSpec{parseOp("@validateByteRange " + tc.arg), {Name: "validatebyterange", Arg: tc.arg}} {
			hit, caps := engine.matchOp(op, tc.value, tx.New())
			if hit != tc.hit || caps != nil {
				t.Errorf("arg=%q value=%q hit=%t caps=%q want=%t", tc.arg, tc.value, hit, caps, tc.hit)
			}
		}
	}
}
