package rules

import (
	"fmt"
	"strings"
	"testing"

	"fbiwaf/internal/tx"
)

func TestDirectiveBoundaryRejectsWholeFile(t *testing.T) {
	for _, directive := range []string{
		`SecDefaultActionOops "phase:2,deny"`, `SecMarker END`, `SecRuleEngine Off`,
		`Include other.conf`, `SecRuleRemoveById 1`, `UnknownDirective value`,
		`SecRuleOops ARGS:q "@streq hit" "id:prefix,deny"`,
		`SecActionOops "id:prefix,pass"`, `SecRuleEngine ARGS:q "@streq hit" "deny"`,
		"SecRule\vARGS:q \"@streq hit\" \"deny\"",
	} {
		for _, position := range []string{"before", "after", "chain"} {
			t.Run(position+"/"+strings.Fields(directive)[0], func(t *testing.T) {
				root := `SecAction "id:bad,phase:2,pass,noscore,setvar:tx.leak=1"`
				source, line := directive+"\n"+root, 1
				if position == "after" {
					source, line = root+"\n"+directive, 2
				} else if position == "chain" {
					source, line = `SecRule ARGS:q "@streq hit" "id:bad,phase:2,allow,chain,setvar:tx.leak=1"`+"\n"+directive+"\n"+`SecRule ARGS:q "@streq hit" "pass"`, 2
				}
				rs, es := ParseFile("boundary.conf", source)
				if len(rs) != 0 || len(es) != 1 || !strings.Contains(es[0].Error(), fmt.Sprintf("boundary.conf:%d: unsupported directive", line)) {
					t.Fatalf("rules=%d errors=%v", len(rs), es)
				}
				for _, detect := range []bool{false, true} {
					e := New(Options{})
					e.Load(map[string]string{"00-bad.conf": source, "10-guard.conf": `SecRule ARGS:q "@streq hit" "id:guard,phase:2,deny,severity:CRITICAL"`})
					tr := tx.New()
					tr.Args.Add("q", "hit", "get")
					if detect {
						e.Detect(tr, 2, nil)
					} else {
						e.Evaluate(tr, 2)
					}
					if tr.GetTX("leak") != "" || tr.RuleID != "guard" || tr.Action != "deny" || len(tr.Findings()) != 1 || e.Stats().Rules != 1 {
						t.Errorf("detect=%v TX=%v action=%s id=%s findings=%v stats=%+v", detect, tr.TX, tr.Action, tr.RuleID, tr.Findings(), e.Stats())
					}
				}
			})
		}
	}
}

func TestDirectiveBoundaryPreflightAndSourceLines(t *testing.T) {
	body := "# comment\nSecRule REMOTE_ADDR \"@ipMatchFromFile missing-file.txt\" \\\n\"id:io,phase:1,deny\"\n\nSecDefaultActionOops \\\n\"phase:2,deny\"\n"
	rs, es := ParseFile("preflight.conf", body)
	if len(rs) != 0 || len(es) != 1 || !strings.Contains(es[0].Error(), "preflight.conf:5: unsupported directive") {
		t.Fatalf("preflight must reject directive before file operators: rules=%d errors=%v", len(rs), es)
	}
	rs, es = ParseFile("valid.conf", "# SecDefaultAction ignored as comment\n\n sEcAcTiOn\t\"id:init,phase:2,pass,noscore,setvar:tx.ready=1\"\nSeCrUlE\tARGS:q \\\n\"@streq hit\" \\\n\"id:guard,phase:2,deny\"\n")
	if len(es) != 0 || len(rs) != 2 || rs[0].Line != 3 || rs[1].Line != 4 {
		t.Fatalf("valid mixed-case/continuation file: rules=%v errors=%v", rs, es)
	}
	for _, prefix := range []string{"\ufeff# encoding marker\n", "\ufeff"} {
		rs, es := ParseFile("bom.conf", prefix+`SecAction "id:init,pass"`)
		if len(es) != 0 || len(rs) != 1 {
			t.Errorf("leading BOM: rules=%d errors=%v", len(rs), es)
		}
	}
}
