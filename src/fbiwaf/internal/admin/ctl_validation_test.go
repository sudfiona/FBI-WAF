package admin

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// Keep ctl source validation at the real authenticated mutation boundary, with
// rejected candidates unable to replace either persisted or active policy.
func TestV1CtlValidationHTTP(t *testing.T) {
	rule := func(id, uri, extra string) string {
		return fmt.Sprintf(`SecRule REQUEST_URI "@contains %s" "id:%s,phase:1,deny,status:403,t:none,%s"`, uri, id, extra)
	}
	valid := rule(transformNamesRuleID, "/round54/blocked", "ctl:ruleEngine=On")

	for _, tc := range []struct{ name, actions string }{
		{"single_mixed_case_spaces", "CtL:'  RuLeEnGiNe = oN  '"},
		{"quoted_list_all_keys_boolean_aliases", "ctl:'ruleEngine = 1, ReQuEsTbOdYaCcEsS = oFf, RESPONSEBODYACCESS = 0'"},
		{"secaction_list", "ctl:'ruleEngine=On,requestBodyAccess=1,responseBodyAccess=Off'"},
	} {
		t.Run("control/"+tc.name, func(t *testing.T) {
			f := newTransformNamesHTTPFixture(t)
			content := func(uri string) string {
				if tc.name == "secaction_list" {
					return fmt.Sprintf("SecAction \"id:%s,phase:1,pass,nolog,%s\"", transformNamesRuleID, tc.actions)
				}
				return rule(transformNamesRuleID, uri, tc.actions)
			}
			want := http.StatusForbidden
			if tc.name == "secaction_list" {
				want = 0
			}
			created := content("/round54/blocked")
			f.request(t, http.MethodPost, "/api/v1/rules", transformNamesRuleID, created, f.token, http.StatusOK)
			assertRuleArityDecision(t, f, "/round54/blocked", want)
			assertRuleArityDecision(t, f, "/round54/clean", 0)
			updated := content("/round54/updated")
			f.request(t, http.MethodPut, "/api/v1/rules/"+transformNamesRuleID, transformNamesRuleID, updated, f.token, http.StatusOK)
			assertRuleArityDecision(t, f, "/round54/updated", want)
			assertRuleArityDecision(t, f, "/round54/blocked", 0)
			if got := f.snapshot(t).files["v1-"+transformNamesRuleID+".conf"]; got != updated {
				t.Errorf("valid ctl update not persisted: got=%q want=%q", got, updated)
			}
		})
	}

	type badCase struct {
		name, diagnostic string
		line             int
		build            func(string) string
	}
	var cases []badCase
	for _, tc := range []struct{ name, actions string }{
		{"empty_argument", "ctl:"},
		{"missing_equals", "ctl:ruleEngine"},
		{"empty_key", "ctl:' =On'"},
		{"empty_value", "ctl:'ruleEngine= '"},
		{"unknown_key", "ctl:ruleEngnie=Off"},
		{"unsupported_boolean", "ctl:ruleEngine=DetectionOnly"},
		{"extra_equals", "ctl:requestBodyAccess=On=Off"},
		{"macro_key", "ctl:'%{tx.key}=Off'"},
		{"macro_value", "ctl:'responseBodyAccess=%{tx.value}'"},
		{"later_invalid_list_entry", "ctl:'requestBodyAccess=On,responseBodyAccess=maybe'"},
		{"trailing_empty_list_entry", "ctl:'ruleEngine=On,'"},
	} {
		cases = append(cases, badCase{
			name: tc.name, diagnostic: "invalid ctl action:", line: 3,
			build: func(id string) string {
				return "# ctl source location\n\n" + rule(id, "/round54/replacement", tc.actions)
			},
		})
	}
	cases = append(cases, badCase{
		name: "secaction_invalid", diagnostic: "invalid ctl action:", line: 3,
		build: func(id string) string {
			return fmt.Sprintf("# SecAction source location\n\nSecAction \"id:%s,phase:1,pass,nolog,ctl:'requestBodyAccess=On,unknown=Off'\"", id)
		},
	})
	// The pre-existing transform-specific rejection keeps its precise diagnostic.
	cases = append(cases, badCase{
		name: "existing_transform_diagnostic", diagnostic: "unsupported transformation t:unknown", line: 3,
		build: func(id string) string {
			return "# transform source location\n\n" + rule(id, "/round54/replacement", "ctl:requestBodyAccess=On,T:unknown")
		},
	})
	for position, name := range []string{"root", "middle", "child"} {
		cases = append(cases, badCase{
			name: "chain_" + name, diagnostic: "invalid ctl action:", line: position + 3,
			build: func(id string) string {
				rows := []string{
					fmt.Sprintf(`SecRule REQUEST_URI "@contains /round54/replacement" "id:%s,phase:1,allow,chain,ctl:requestBodyAccess=On"`, id),
					`SecRule REQUEST_URI "@contains /round54/replacement" "chain,setvar:tx.ctl_leak=1"`,
					`SecRule REQUEST_URI "@contains /round54/replacement" "setvar:tx.ctl_leak=2"`,
				}
				rows[position] = strings.TrimSuffix(rows[position], `"`) + `,ctl:responseBodyAccess=unknown"`
				return "# chain ctl source location\n\n" + strings.Join(rows, "\n")
			},
		})
	}

	for index, tc := range cases {
		for _, operation := range []string{"create", "update"} {
			t.Run("reject/"+tc.name+"/"+operation, func(t *testing.T) {
				f := newTransformNamesHTTPFixture(t)
				f.request(t, http.MethodPost, "/api/v1/rules", transformNamesRuleID, valid, f.token, http.StatusOK)
				assertRuleArityDecision(t, f, "/round54/blocked", http.StatusForbidden)
				assertRuleArityDecision(t, f, "/round54/clean", 0)
				id, method, path := fmt.Sprint(100015401+index), http.MethodPost, "/api/v1/rules"
				if operation == "update" {
					id, method, path = transformNamesRuleID, http.MethodPut, "/api/v1/rules/"+transformNamesRuleID
				}
				before := f.snapshot(t)
				response := f.request(t, method, path, id, tc.build(id), f.token, http.StatusBadRequest)
				for _, want := range []string{"invalid rule syntax", tc.diagnostic, fmt.Sprintf("v1-%s.conf:%d:", id, tc.line)} {
					if !strings.Contains(response, want) {
						t.Errorf("missing ctl diagnostic %q: %s", want, response)
					}
				}
				f.assertUnchanged(t, before)
				assertRuleArityDecision(t, f, "/round54/blocked", http.StatusForbidden)
				assertRuleArityDecision(t, f, "/round54/clean", 0)
				assertRuleArityDecision(t, f, "/round54/replacement", 0)
			})
		}
	}
}
