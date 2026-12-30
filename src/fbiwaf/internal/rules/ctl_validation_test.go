package rules

import (
	"fmt"
	"strings"
	"testing"

	"fbiwaf/internal/tx"
)

func TestCtlValidationRejectInvalid(t *testing.T) {
	for _, arg := range []string{"", "unknown=Off", "ruleEngin=Off", "ruleEngine", "=Off", "ruleEngine=", "ruleEngine=DetectionOnly", "ruleEngine=of", "ruleEngine=2", "ruleEngine=Off=On", "%{tx.key}=Off", "ruleEngine=%{tx.value}", "requestBodyAccess=false", "responseBodyAccess=true", "ruleEngine=Off,", ",ruleEngine=Off", "ruleEngine=Off,,responseBodyAccess=Off", "ruleEngine=Off,unknown=Off", "ruleEngine=Off,responseBodyAccess=bad", "ruleEngine=Off,requestBodyAccess"} {
		for _, directive := range []string{`SecRule ARGS:q "@streq hit" `, "SecAction "} {
			source := directive + `[id:bad,phase:2,allow,setvar:tx.leak=1,ctl:'` + arg + `']`
			rs, errs := ParseFile("ctl.conf", "# line\n\n"+source)
			if len(rs) != 0 || len(errs) != 1 || !strings.Contains(errs[0].Error(), "ctl.conf:3: invalid ctl action:") {
				t.Errorf("arg=%q source=%s roots=%d errors=%v", arg, source, len(rs), errs)
			}
		}
	}
}

func TestCtlValidationKnownParameters(t *testing.T) {
	for _, key := range []string{"ruleEngine", "requestBodyAccess", "responseBodyAccess"} {
		for _, value := range []string{"On", "Off", "0", "1"} {
			for _, directive := range []string{`SecRule ARGS:q "@streq hit" `, "SecAction "} {
				source := directive + `[id:valid,phase:2,noscore,ctl:' ` + strings.ToUpper(key) + ` = ` + strings.ToLower(value) + ` ']`
				rs, errs := ParseFile("ctl.conf", source)
				if len(rs) != 1 || len(errs) != 0 {
					t.Errorf("source=%s roots=%d errors=%v", source, len(rs), errs)
				}
			}
		}
	}
	for _, source := range []string{
		`SecAction [id:list,phase:2,ctl:'ruleEngine=Off,requestBodyAccess=0,responseBodyAccess=Off']`,
		`SecAction "id:repeated,phase:2,ctl:ruleEngine=On,ctl:responseBodyAccess=1"`,
		`SecAction [id:literal,phase:2,msg:'ctl:unknown=invalid']`,
	} {
		rs, errs := ParseFile("ctl.conf", source)
		if len(rs) != 1 || len(errs) != 0 {
			t.Errorf("source=%s roots=%d errors=%v", source, len(rs), errs)
		}
	}
}

func TestCtlValidationIsolateChains(t *testing.T) {
	rows := []string{
		`SecRule ARGS:q "@streq hit" "id:bad,phase:2,allow,chain,setvar:tx.leak=1"`,
		`SecRule ARGS:q "@streq hit" "phase:2,chain,setvar:tx.leak=2"`,
		`SecRule ARGS:q "@streq hit" "phase:2,setvar:tx.leak=3"`,
	}
	for position := range rows {
		for _, arg := range []string{"unknown=Off", "ruleEngine=bad", "ruleEngine=Off,requestBodyAccess=bad"} {
			for _, detect := range []bool{false, true} {
				t.Run(fmt.Sprintf("%d/%s/detect=%t", position, arg, detect), func(t *testing.T) {
					bad := append([]string(nil), rows...)
					bad[position] = strings.TrimSuffix(bad[position], `"`) + ",ctl:'" + arg + `'"`
					e := New(Options{})
					e.Load(map[string]string{"ctl.conf": strings.Join(bad, "\n") + "\n" + `SecRule ARGS:q "@streq hit" "id:guard,phase:2,deny,noscore,status:451"`})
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
					if tr.RuleID != "guard" || tr.Action != "deny" || tr.Status != 451 || tr.GetTX("leak") != "" || tr.RuleEngineOff || tr.BodyAccessOff || tr.RespAccessOff || len(tr.Findings()) != 1 {
						t.Errorf("transaction=%+v findings=%+v", tr, tr.Findings())
					}
				})
			}
		}
	}
}
