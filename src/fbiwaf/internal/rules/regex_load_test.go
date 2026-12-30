package rules

import (
	"fmt"
	"strings"
	"testing"

	"fbiwaf/internal/tx"
)

func TestRegexLoadRejectsInvalidPatterns(t *testing.T) {
	for _, operator := range []string{"@rx [", "!@rx [", "@rxglobal (", "[", "@rx (?=secret)", `@rx (a)\1`, "@rx [z-a]"} {
		source := fmt.Sprintf(`SecRule ARGS:q "%s" "id:broken,phase:2,deny"`, operator)
		rs, errs := ParseFile("bad-regex.conf", source)
		if len(rs) != 0 || len(errs) != 1 || !strings.Contains(errs[0].Error(), "bad-regex.conf:1:") {
			t.Errorf("operator=%q roots=%d errors=%v", operator, len(rs), errs)
		}
	}
}

func TestRegexLoadCompilesValidPatterns(t *testing.T) {
	e := New(Options{})
	for _, raw := range []string{"@rx ^(A)$", "@rxglobal ^(A)$", "^(A)$"} {
		op := parseOp(raw)
		if err := op.validationError(); err != nil || op.compiledRE == nil {
			t.Fatalf("operator=%q compiled=%v error=%v", raw, op.compiledRE, err)
		}
		for _, value := range []string{"A", "B", "AA", ""} {
			hit, captures := e.matchOp(op, value, tx.New())
			if hit != (value == "A") || (hit && (len(captures) != 2 || captures[0] != "A" || captures[1] != "A")) {
				t.Errorf("operator=%q input=%q hit=%t captures=%q", raw, value, hit, captures)
			}
		}
		// Callers that construct OpSpec directly retain the fallback contract.
		hit, captures := e.matchOp(OpSpec{Name: op.Name, Arg: op.Arg}, "A", tx.New())
		if !hit || len(captures) != 2 || captures[1] != "A" {
			t.Errorf("manual operator=%q hit=%t captures=%q", raw, hit, captures)
		}
	}
	for _, raw := range []string{"@rx", "@rxglobal"} {
		op := parseOp(raw)
		hit, _ := e.matchOp(op, "", tx.New())
		if op.compiledRE == nil || op.validationError() != nil || !hit {
			t.Errorf("empty regexp operator=%q compiled=%v error=%v hit=%t", raw, op.compiledRE, op.validationError(), hit)
		}
	}
}

func TestRegexLoadDropsInvalidChains(t *testing.T) {
	for _, broken := range []string{
		`SecRule ARGS:q "@rx [" "id:bad,phase:2,deny,chain,setvar:tx.leak=1"
SecRule ARGS:q "@streq A" "capture"`,
		`SecRule ARGS:q "@streq A" "id:bad,phase:2,deny,chain,setvar:tx.leak=1"
SecRule ARGS:q "!@rx (" "chain"
SecRule ARGS:q "@streq A" "capture"`,
	} {
		for _, detect := range []bool{false, true} {
			e := New(Options{})
			e.Load(map[string]string{"chain-regex.conf": broken + "\n" + `SecRule ARGS:q "@rx ^(A)$" "id:guard,phase:2,deny,capture"`})
			if stats := e.Stats(); stats.Rules != 1 || len(stats.Errors) != 1 {
				t.Errorf("stats=%+v", stats)
			}
			tr := tx.New()
			tr.Args.Add("q", "A", "get")
			if detect {
				e.Detect(tr, 2, nil)
			} else {
				e.Evaluate(tr, 2)
			}
			if tr.RuleID != "guard" || tr.GetTX("leak") != "" || tr.GetTX("1") != "A" {
				t.Errorf("detect=%t action=%q rule=%q tx=%v", detect, tr.Action, tr.RuleID, tr.TX)
			}
		}
	}
}
