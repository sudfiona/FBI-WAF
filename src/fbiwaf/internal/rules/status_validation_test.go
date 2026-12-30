package rules

import (
	"fmt"
	"strconv"
	"strings"
	"testing"

	"fbiwaf/internal/tx"
)

func TestStatusValidationRejectsInvalidDeclarations(t *testing.T) {
	bad := []string{"", "0", "-1", "199", "200", "302", "399", "600", "999", "1000", "abc", "403x", "403.0", "4e2", "0x193", "%{tx.code}", "４０３", " 403", "403 ", "403 451", "999999999999999999999999999999"}
	for _, value := range bad {
		for _, action := range []string{"status:", "deny:", "block:status:", "drop:"} {
			// Empty disruptive arguments retain their existing no-argument form.
			if value == "" && (action == "deny:" || action == "drop:") {
				continue
			}
			for _, directive := range []string{`SecRule ARGS:q "@streq hit" `, `SecAction `} {
				t.Run(strings.Fields(directive)[0]+"/"+action+strconv.Quote(value), func(t *testing.T) {
					source := directive + `[id:bad,phase:2,allow,setvar:tx.leak=yes,` + action + `'` + value + `']`
					if action == "block:status:" {
						source = directive + `[id:bad,phase:2,allow,setvar:tx.leak=yes,block:'status:` + value + `']`
					}
					rows, errs := ParseFile("status.conf", "# location\n\n"+source)
					if len(rows) != 0 || len(errs) != 1 || !strings.Contains(errs[0].Error(), "status.conf:3: invalid status action:") {
						t.Errorf("bad status published: rows=%d errors=%v source=%s", len(rows), errs, source)
					}
				})
			}
		}
	}
}

func TestStatusValidationRetainsValidRangeAndActionOrder(t *testing.T) {
	for code := 400; code <= 599; code++ {
		for _, actions := range []string{
			"deny,status:" + strconv.Itoa(code),
			"deny:" + strconv.Itoa(code),
			"block:status:" + strconv.Itoa(code),
			"drop:" + strconv.Itoa(code),
		} {
			assertStatusExecution(t, actions, code)
		}
	}
	for _, tc := range []struct {
		actions string
		status  int
	}{
		{"deny", 0}, {"block", 0}, {"drop", 0},
		{"deny,status:+00403", 403}, {"deny, StAtUs : 00451 ", 451},
		{"deny,status:400,status:599", 599}, {"status:599,deny:451", 451},
		{"deny:status:451,status:503", 503}, {"drop:status:444", 444},
	} {
		assertStatusExecution(t, tc.actions, tc.status)
	}
}

func assertStatusExecution(t *testing.T, actions string, want int) {
	t.Helper()
	for _, detect := range []bool{false, true} {
		e := New(Options{})
		e.Load(map[string]string{"status.conf": `SecAction "id:valid,phase:2,noscore,` + actions + `"`})
		if s := e.Stats(); len(s.Errors) != 0 || s.Rules != 1 {
			t.Fatalf("valid actions %q rejected: %+v", actions, s)
		}
		tr := tx.New()
		if detect {
			e.Detect(tr, 2, nil)
		} else {
			e.Evaluate(tr, 2)
		}
		if tr.Status != want || len(tr.Findings()) != 1 || tr.RuleID != "valid" {
			t.Fatalf("actions=%q detect=%t status=%d want=%d findings=%v", actions, detect, tr.Status, want, tr.Findings())
		}
	}
}

func TestStatusValidationDiscardsChainAndEveryDuplicate(t *testing.T) {
	for _, bad := range []string{"status:451,status:abc", "status:abc,status:451", "deny:999,status:451", "block:status:200", "drop:Status:451"} {
		for position := 0; position < 3; position++ {
			rows := []string{
				`SecRule ARGS:q "@streq hit" "id:bad,phase:2,allow,setvar:tx.leak=root,chain"`,
				`SecRule ARGS:q "@streq hit" "setvar:tx.leak=middle,chain"`,
				`SecRule ARGS:q "@streq hit" "setvar:tx.leak=tail"`,
			}
			rows[position] = strings.TrimSuffix(rows[position], `"`) + "," + bad + `"`
			for _, detect := range []bool{false, true} {
				e := New(Options{})
				e.Load(map[string]string{"status.conf": strings.Join(rows, "\n") + "\n" + `SecRule ARGS:q "@streq hit" "id:guard,phase:2,deny,noscore,status:451"`})
				if s := e.Stats(); s.Rules != 1 || s.Chained != 0 || len(s.Errors) != 1 || !strings.Contains(s.Errors[0], fmt.Sprintf("status.conf:%d: invalid status action:", position+1)) {
					t.Errorf("bad chain published: %+v", s)
				}
				tr := tx.New()
				tr.Args.Add("q", "hit", "get")
				if detect {
					e.Detect(tr, 2, nil)
				} else {
					e.Evaluate(tr, 2)
				}
				if tr.Status != 451 || tr.Action != "deny" || tr.RuleID != "guard" || tr.GetTX("leak") != "" || len(tr.Findings()) != 1 {
					t.Errorf("bad=%q position=%d detect=%t status=%d action=%s TX=%v findings=%v", bad, position, detect, tr.Status, tr.Action, tr.TX, tr.Findings())
				}
			}
		}
	}
}
