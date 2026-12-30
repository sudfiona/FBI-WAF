package rules

import (
	"fmt"
	"strings"
	"testing"

	"fbiwaf/internal/tx"
)

func TestPhaseValidationRejectsUnscheduledOrMalformed(t *testing.T) {
	for _, value := range []string{"", "0", "-1", "5", "99", "-0", "+0", "2147483648", "9999999999999999999999999999", "one", "request", "response", "1x", "1.0", "1e0", "0x1", "%{tx.phase}", "１", "١", " 1 ", "1 2"} {
		for _, directive := range []string{`SecRule ARGS:q "@streq hit" `, `SecAction `} {
			t.Run(strings.Fields(directive)[0]+"/"+fmt.Sprintf("%q", value), func(t *testing.T) {
				source := directive + `[id:bad,allow,setvar:tx.leak=1,phase:'` + value + `']`
				rows, errs := ParseFile("phase.conf", "# source\n\n"+source)
				if len(rows) != 0 || len(errs) != 1 || !strings.Contains(errs[0].Error(), "phase.conf:3: invalid phase action:") {
					t.Errorf("unscheduled or malformed declaration accepted: rows=%d errors=%v", len(rows), errs)
				}
			})
		}
	}
}

func TestPhaseValidationKnownFormsAndFirstDeclaration(t *testing.T) {
	for _, tc := range []struct {
		actions string
		phase   int
	}{
		{"", 2}, {",phase:1", 1}, {",phase:2", 2}, {",phase:3", 3}, {",phase:4", 4},
		{",PhAsE:'+01'", 1}, {",phase:0002", 2}, {",phase:03,phase:4", 3},
	} {
		for _, directive := range []string{`SecRule ARGS:q "@streq hit" `, `SecAction `} {
			rows, errs := ParseFile("phase.conf", directive+`[id:valid,noscore,setvar:tx.ready=yes`+tc.actions+`]`)
			if len(rows) != 1 || len(errs) != 0 || rows[0].Phase != tc.phase {
				t.Fatalf("source=%q rows=%v errors=%v", tc.actions, rows, errs)
			}
			for _, detect := range []bool{false, true} {
				e := New(Options{})
				e.Load(map[string]string{"phase.conf": directive + `[id:valid,noscore,setvar:tx.ready=yes` + tc.actions + `]`})
				tr := tx.New()
				tr.Args.Add("q", "hit", "get")
				for phase := 1; phase <= 4; phase++ {
					if detect {
						e.Detect(tr, phase, nil)
					} else {
						e.Evaluate(tr, phase)
					}
					if got, want := tr.GetTX("ready"), phase >= tc.phase; (got == "yes") != want {
						t.Errorf("actions=%q detect=%t phase=%d ready=%q", tc.actions, detect, phase, got)
					}
				}
				if len(tr.Findings()) != 1 {
					t.Errorf("expected one execution: %v", tr.Findings())
				}
			}
		}
	}
}

func TestPhaseValidationIsolatesEntireChainAndAllDeclarations(t *testing.T) {
	rows := []string{
		`SecRule ARGS:q "@streq hit" "id:bad,phase:2,allow,setvar:tx.leak=root,chain"`,
		`SecRule ARGS:q "@streq hit" "phase:1,setvar:tx.leak=middle,chain"`,
		`SecRule ARGS:q "@streq hit" "phase:4,setvar:tx.leak=tail"`,
	}
	for position := range rows {
		for _, detect := range []bool{false, true} {
			bad := append([]string(nil), rows...)
			// A valid earlier phase must not hide the later invalid declaration.
			bad[position] = strings.TrimSuffix(bad[position], `"`) + `,phase:5"`
			e := New(Options{})
			e.Load(map[string]string{"phase.conf": strings.Join(bad, "\n") + "\n" + `SecRule ARGS:q "@streq hit" "id:guard,phase:2,deny,noscore,status:451"`})
			if s := e.Stats(); s.Rules != 1 || s.Chained != 0 || len(s.Errors) != 1 || !strings.Contains(s.Errors[0], fmt.Sprintf("phase.conf:%d: invalid phase action:", position+1)) {
				t.Errorf("bad chain published: %+v", s)
			}
			tr := tx.New()
			tr.Args.Add("q", "hit", "get")
			if detect {
				e.Detect(tr, 2, nil)
			} else {
				e.Evaluate(tr, 2)
			}
			if tr.RuleID != "guard" || tr.Status != 451 || tr.Action != "deny" || tr.GetTX("leak") != "" || len(tr.Findings()) != 1 {
				t.Errorf("detect=%t position=%d findings=%v action=%q TX=%v", detect, position, tr.Findings(), tr.Action, tr.TX)
			}
		}
	}
	valid, errs := ParseFile("phase.conf", strings.Join(rows, "\n"))
	if len(errs) != 0 || len(valid) != 1 || len(valid[0].Chain) != 2 || valid[0].Phase != 2 || valid[0].Chain[0].Phase != 2 || valid[0].Chain[1].Phase != 2 {
		t.Errorf("valid child phase inheritance changed: rows=%v errors=%v", valid, errs)
	}
}
