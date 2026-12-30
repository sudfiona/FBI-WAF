package rules

import (
	"fmt"
	"strings"
	"testing"

	"fbiwaf/internal/tx"
)

func TestRuleArityRejectsTrailingArguments(t *testing.T) {
	for _, directive := range []string{
		`SecRule ARGS:q "@streq hit" "id:bad,phase:2,allow,setvar:tx.leak=1"`,
		`SecAction "id:bad,phase:2,pass,noscore,setvar:tx.leak=1"`,
	} {
		for i, suffix := range []string{` extra`, ` "extra"`, ` # inline comment`, ` SecAction "pass"`, ` "unfinished`, "\t[]", `junk`, `"extra"`} {
			t.Run(fmt.Sprintf("%s/%d", strings.Fields(directive)[0], i), func(t *testing.T) {
				rows, errors := ParseFile("arity.conf", "# source\n"+directive+suffix)
				if len(rows) != 0 || len(errors) != 1 || !strings.Contains(errors[0].Error(), "arity.conf:2: unexpected trailing input") {
					t.Fatalf("trailing input accepted: rows=%d errors=%v", len(rows), errors)
				}
			})
		}
	}
}

func TestRuleArityIsolatesMalformedChain(t *testing.T) {
	guard := `SecRule ARGS:q "@streq hit" "id:guard,phase:2,deny,severity:CRITICAL"`
	for _, malformed := range []string{
		`SecRule ARGS:q "@streq hit" "id:bad,phase:2,allow,setvar:tx.leak=1" ignored`,
		`SecAction "id:bad,phase:2,pass,noscore,setvar:tx.leak=1" ignored`,
		`SecRule ARGS:q "@streq hit" "id:bad,phase:2,allow,chain,setvar:tx.leak=1"` + "\n" + `SecRule ARGS:q "@streq hit" "setvar:tx.child=1" ignored`,
		`SecRule ARGS:q "@streq hit" "id:bad,phase:2,allow,chain,setvar:tx.leak=1" ignored` + "\n" + `SecRule ARGS:q "@streq hit" "phase:2,pass,noscore,setvar:tx.child=1,chain"` + "\n" + `SecRule ARGS:q "@streq hit" "phase:2,pass,noscore,setvar:tx.tail=1"`,
	} {
		for _, detect := range []bool{false, true} {
			e := New(Options{})
			e.Load(map[string]string{"arity.conf": malformed + "\n" + guard})
			if e.Stats().Rules != 1 || len(e.Stats().Errors) != 1 {
				t.Fatalf("malformed rule survived or guard swallowed: %+v", e.Stats())
			}
			tr := tx.New()
			tr.Args.Add("q", "hit", "get")
			if detect {
				e.Detect(tr, 2, nil)
			} else {
				e.Evaluate(tr, 2)
			}
			if tr.RuleID != "guard" || tr.Action != "deny" || len(tr.Findings()) != 1 || tr.GetTX("leak") != "" || tr.GetTX("child") != "" || tr.GetTX("tail") != "" {
				t.Errorf("detect=%v id=%q action=%q findings=%v TX=%v", detect, tr.RuleID, tr.Action, tr.Findings(), tr.TX)
			}
		}
	}
}

func TestRuleArityValidControlsAndPreparationOrder(t *testing.T) {
	for _, source := range []string{
		`SecRule ARGS:q "@streq hit" "id:ok,phase:2,deny"` + " \t",
		`SecAction "id:ok,phase:2,pass,setvar:tx.text='SecAction # literal'"` + "\t ",
		`SecRule ARGS:q "@streq hit" [id:ok,phase:2,deny]` + "\t",
		`SecAction [id:ok,pass,msg:'nested [value] and # text']`,
		`SecAction "id:ok,pass,msg:'escaped \"quote\" text'"`,
		`SecAction "id:ok,pass"` + "\v\f\u00a0",
		"# comment\nSeCrUlE ARGS:q \\\n\"@streq hit\" \\\n\"id:ok,phase:2,deny\" \t\n# trailing full line comment",
	} {
		rows, errors := ParseFile("valid.conf", source)
		if len(rows) != 1 || len(errors) != 0 {
			t.Errorf("valid syntax changed: rows=%d errors=%v source=%q", len(rows), errors, source)
		}
	}
	for _, source := range []string{`SecAction [id:bad,pass]extra`, `SecAction [id:bad,pass] [pass]`, `SecAction [id:bad,pass`} {
		rows, errors := ParseFile("bracket.conf", source)
		if len(rows) != 0 || len(errors) != 1 {
			t.Errorf("malformed bracket action accepted: rows=%d errors=%v", len(rows), errors)
		}
	}
	for _, source := range []string{
		`SecRule ARGS:q "@rx (" "id:bad,phase:2,deny" extra`,
		`SecRule ARGS:q "@pmFromFile missing-file.txt" "id:bad,phase:2,deny" extra`,
		`SecRule REMOTE_ADDR "@ipMatchFromFile missing-file.txt" "id:bad,phase:2,deny" extra`,
	} {
		rows, errors := ParseFile("prepare.conf", "# comment\n"+source)
		if len(rows) != 0 || len(errors) != 1 || !strings.Contains(errors[0].Error(), "prepare.conf:2: unexpected trailing input") {
			t.Errorf("trailing syntax must precede operator preparation: rows=%d errors=%v", len(rows), errors)
		}
	}
}
