package admin

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// Keep the actual HTTP mutation boundary, persisted state, and both live engine
// entry points in the same regression. Each candidate uses a fresh fixture.
func TestV1ActionNamesHTTP(t *testing.T) {
	rule := func(id, uri, extra string) string {
		return fmt.Sprintf(`SecRule REQUEST_URI "@contains %s" "ID:%s,PhAsE:1,DeNy,StAtUs:403,T:NoNe,%s"`, uri, id, extra)
	}
	valid := rule(transformNamesRuleID, "/round52/blocked", "MsG:'dney,multiMatch,initcol',TaG:unknown")

	t.Run("control/mixed_case_create_update_and_unauthorized", func(t *testing.T) {
		f := newTransformNamesHTTPFixture(t)
		before := f.snapshot(t)
		f.request(t, http.MethodPost, "/api/v1/rules", transformNamesRuleID, valid, "", http.StatusUnauthorized)
		f.assertUnchanged(t, before)
		f.request(t, http.MethodPost, "/api/v1/rules", transformNamesRuleID, valid, f.token, http.StatusOK)
		assertRuleArityDecision(t, f, "/round52/blocked", http.StatusForbidden)
		assertRuleArityDecision(t, f, "/round52/clean", 0)
		updated := rule(transformNamesRuleID, "/round52/updated", "LoG,AuDiTlOg,VeR:'unknown',PaRaNoIa:1")
		before = f.snapshot(t)
		f.request(t, http.MethodPut, "/api/v1/rules/"+transformNamesRuleID, transformNamesRuleID, updated, "", http.StatusUnauthorized)
		f.assertUnchanged(t, before)
		assertRuleArityDecision(t, f, "/round52/blocked", http.StatusForbidden)
		f.request(t, http.MethodPut, "/api/v1/rules/"+transformNamesRuleID, transformNamesRuleID, updated, f.token, http.StatusOK)
		assertRuleArityDecision(t, f, "/round52/updated", http.StatusForbidden)
		assertRuleArityDecision(t, f, "/round52/blocked", 0)
		if got := f.snapshot(t).files["v1-"+transformNamesRuleID+".conf"]; got != updated {
			t.Errorf("mixed-case action update not persisted: got=%q want=%q", got, updated)
		}
	})

	type badCase struct {
		name, diagnostic string
		line             int
		build            func(string) string
	}
	var cases []badCase
	for _, action := range []struct{ name, text string }{
		{"deny_typo", "dney"},
		{"capture_typo", "captuer"},
		{"setvar_typo", "setvra:tx.leak=1"},
		{"unknown_bare", "unknown"},
		{"unknown_argument", "unknown:value"},
		{"dynamic_name", "%{tx.action}"},
		{"non_ascii", "拒绝"},
		{"unwired_initcol", "initcol:ip=%{REMOTE_ADDR}"},
		{"unwired_multimatch", "multiMatch"},
		{"unwired_skip", "skip:1"},
		{"unwired_skipafter", "skipAfter:END"},
		{"unwired_expirevar", "expirevar:tx.foo=60"},
	} {
		for _, directive := range []string{"secrule", "secaction"} {
			cases = append(cases, badCase{
				name: directive + "/" + action.name, diagnostic: "unsupported action ", line: 3,
				build: func(id string) string {
					line := rule(id, "/round52/replacement", action.text)
					if directive == "secaction" {
						line = fmt.Sprintf(`SecAction "id:%s,phase:1,pass,nolog,setvar:tx.leak=1,%s"`, id, action.text)
					}
					return "# action name source location\n\n" + line
				},
			})
		}
	}
	for position, name := range []string{"root", "child", "middle"} {
		cases = append(cases, badCase{
			name: "chain/" + name, diagnostic: "unsupported action ", line: position + 3,
			build: func(id string) string {
				rows := []string{
					fmt.Sprintf(`SecRule REQUEST_URI "@contains /round52/replacement" "id:%s,phase:1,allow,chain,setvar:tx.leak=1"`, id),
					`SecRule REQUEST_URI "@contains /round52/replacement" "chain,setvar:tx.leak=2"`,
					`SecRule REQUEST_URI "@contains /round52/replacement" "chain,setvar:tx.leak=3"`,
					`SecRule REQUEST_URI "@contains /round52/replacement" "chain,setvar:tx.leak=4"`,
					`SecRule REQUEST_URI "@contains /round52/replacement" "setvar:tx.leak=5"`,
					`SecRule REQUEST_URI "@contains /round52/candidate-guard" "id:candidate-guard,phase:1,deny,status:403"`,
				}
				rows[position] = strings.TrimSuffix(rows[position], `"`) + `,dney"`
				return "# chain source location\n\n" + strings.Join(rows, "\n")
			},
		})
	}
	// The existing transform-specific error remains distinct from action names.
	cases = append(cases, badCase{
		name: "existing_transform_diagnostic", diagnostic: "unsupported transformation t:unknown", line: 3,
		build: func(id string) string {
			return "# transform source location\n\n" + rule(id, "/round52/replacement", "T:unknown")
		},
	})

	for index, tc := range cases {
		for _, operation := range []string{"create", "update"} {
			t.Run("reject/"+tc.name+"/"+operation, func(t *testing.T) {
				f := newTransformNamesHTTPFixture(t)
				f.request(t, http.MethodPost, "/api/v1/rules", transformNamesRuleID, valid, f.token, http.StatusOK)
				assertRuleArityDecision(t, f, "/round52/blocked", http.StatusForbidden)
				assertRuleArityDecision(t, f, "/round52/clean", 0)
				id, method, path := fmt.Sprint(10001521+index), http.MethodPost, "/api/v1/rules"
				if operation == "update" {
					id, method, path = transformNamesRuleID, http.MethodPut, "/api/v1/rules/"+transformNamesRuleID
				}
				before := f.snapshot(t)
				response := f.request(t, method, path, id, tc.build(id), f.token, http.StatusBadRequest)
				for _, want := range []string{"invalid rule syntax", tc.diagnostic, fmt.Sprintf("v1-%s.conf:%d:", id, tc.line)} {
					if !strings.Contains(response, want) {
						t.Errorf("missing action diagnostic %q: %s", want, response)
					}
				}
				f.assertUnchanged(t, before)
				assertRuleArityDecision(t, f, "/round52/blocked", http.StatusForbidden)
				assertRuleArityDecision(t, f, "/round52/clean", 0)
				assertRuleArityDecision(t, f, "/round52/replacement", 0)
				assertRuleArityDecision(t, f, "/round52/candidate-guard", 0)
			})
		}
	}
}
