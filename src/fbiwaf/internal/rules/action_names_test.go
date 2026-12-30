package rules

import (
	"fmt"
	"strings"
	"testing"

	"fbiwaf/internal/tx"
)

func TestActionNamesRejectUnsupported(t *testing.T) {
	for _, action := range []string{"dney", "captuer", "setvra:tx.leak=1", "unknown", "unknown:value", "%{tx.action}", "拒绝", "multiMatch", "initcol:ip=%{REMOTE_ADDR}", "skip:1", "skipAfter:END", "expirevar:tx.foo=60"} {
		for _, form := range []string{`"%s"`, `'%s'`, `[%s]`} {
			for _, prefix := range []string{`SecRule ARGS:q "@streq hit" `, `SecAction `} {
				source := prefix + fmt.Sprintf(form, "id:bad,phase:2,allow,setvar:tx.leak=1,"+action)
				rs, errs := ParseFile("actions.conf", "# comment\n\n"+source)
				if len(rs) != 0 || len(errs) != 1 || !strings.Contains(errs[0].Error(), "actions.conf:3: unsupported action ") {
					t.Errorf("action=%q source=%q roots=%d errors=%v", action, source, len(rs), errs)
				}
			}
		}
	}
}

func TestActionNamesIsolateChains(t *testing.T) {
	rows := []string{
		`SecRule ARGS:q "@streq hit" "id:bad,phase:2,allow,chain,setvar:tx.leak=1"`,
		`SecRule ARGS:q "@streq hit" "phase:2,chain,setvar:tx.leak=2"`,
		`SecRule ARGS:q "@streq hit" "phase:2,setvar:tx.leak=3"`,
	}
	for position := range rows {
		for _, action := range []string{"dney", "initcol:ip=1", "multiMatch"} {
			for _, detect := range []bool{false, true} {
				t.Run(fmt.Sprintf("%d/%s/detect=%t", position, action, detect), func(t *testing.T) {
					bad := append([]string(nil), rows...)
					bad[position] = strings.TrimSuffix(bad[position], `"`) + "," + action + `"`
					e := New(Options{})
					e.Load(map[string]string{"actions.conf": strings.Join(bad, "\n") + "\n" + `SecRule ARGS:q "@streq hit" "id:guard,phase:2,deny,severity:CRITICAL"`})
					if s := e.Stats(); s.Rules != 1 || s.Chained != 0 || len(s.Errors) != 1 {
						t.Errorf("stats=%+v", s)
					}
					tr := tx.New()
					tr.Args.Add("q", "hit", "get")
					if detect {
						e.Detect(tr, 2, nil)
					} else {
						e.Evaluate(tr, 2)
					}
					if tr.RuleID != "guard" || tr.Action != "deny" || tr.GetTX("leak") != "" || len(tr.Findings()) != 1 {
						t.Errorf("rule=%q action=%q TX=%v findings=%+v", tr.RuleID, tr.Action, tr.TX, tr.Findings())
					}
				})
			}
		}
	}
}

func TestActionNamesValidControls(t *testing.T) {
	for _, action := range []string{"ID:ok", "MSG:'dney,multiMatch,initcol'", "TAG:unknown", "SEVERITY:CRITICAL", "SETVAR:tx.ready=1", "DENY", "BLOCK", "DROP", "PASS", "ALLOW", "REDIRECT:/ok", "STATUS:403", "CAPTURE", "CTL:ruleEngine=Off", "LOGDATA:unknown", "TAG-TYPE:custom", "NOSCORE", "LOGONLY", "T:NoNe", "PHASE:2", "LOG", "NOLOG", "AUDITLOG", "NOAUDITLOG", "VER:1", "PARANOIA:1"} {
		t.Run(action, func(t *testing.T) {
			rs, errs := ParseFile("valid.conf", `SecAction "id:ok,phase:2,pass,`+action+`"`)
			if len(rs) != 1 || len(errs) != 0 {
				t.Fatalf("roots=%d errors=%v", len(rs), errs)
			}
		})
	}
	// Existing transform diagnostics must remain specific.
	_, errs := ParseFile("transform.conf", `SecAction "phase:2,t:unknown"`)
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), "unsupported transformation t:unknown") {
		t.Fatalf("transform errors=%v", errs)
	}
}
