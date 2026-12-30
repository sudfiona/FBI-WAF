package admin

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"fbiwaf/internal/tx"
)

// This is the product's 400..599 error-page contract. Inline disruptive
// arguments exercise existing executor compatibility, not upstream SecLang.
func TestV1StatusValidationHTTP(t *testing.T) {
	rule := func(id, uri, actions string) string {
		return fmt.Sprintf(`SecRule REQUEST_URI "@contains %s" "id:%s,phase:1,t:none,%s"`, uri, id, actions)
	}
	action := func(id, actions string) string {
		return fmt.Sprintf(`SecAction "id:%s,phase:1,%s"`, id, actions)
	}
	valid := rule(transformNamesRuleID, "/round59/blocked", "deny,status:403")
	// Literal expectations are independent of parser helpers and status selection.
	for _, tc := range []struct {
		name, actions, kind, verdict string
		status                       int
	}{
		{"lower_boundary", "deny,status:400", "rule", "deny", 400},
		{"upper_boundary", "deny,status:599", "rule", "deny", 599},
		{"mixed_case_outer_space", " DeNy , StAtUs : 451 ", "rule", "deny", 451},
		{"plus_zeroes", "deny,status:+00403", "rule", "deny", 403},
		{"quoted_integer", "deny,status:'503'", "rule", "deny", 503},
		{"last_valid_wins", "deny,status:400,status:599", "rule", "deny", 599},
		{"status_without_disruption", "pass,status:451", "rule", "", 451},
		{"default_deny", "deny", "rule", "deny", 0},
		{"default_block", "block", "rule", "deny", 0},
		{"default_drop", "drop", "rule", "drop", 0},
		{"empty_inline_legacy", "deny:", "rule", "deny", 0},
		{"inline_deny_integer", "deny:451", "rule", "deny", 451},
		{"inline_block_prefix", "block:status:503", "rule", "deny", 503},
		{"inline_drop_plus_zeroes", "DrOp:+00403", "rule", "drop", 403},
		{"inline_then_explicit", "deny:451,status:503", "rule", "deny", 503},
		{"explicit_then_inline", "status:503,deny:451", "rule", "deny", 451},
		{"secaction_explicit", "block,status:400", "action", "deny", 400},
		{"secaction_default", "drop", "action", "drop", 0},
		{"secaction_inline", "deny:status:+00403", "action", "deny", 403},
		{"chain_child_status", "deny,status:400", "chain", "deny", 400},
	} {
		t.Run("control/"+tc.name, func(t *testing.T) {
			f := newTransformNamesHTTPFixture(t)
			content := func(uri string) string {
				if tc.kind == "action" {
					return action(transformNamesRuleID, tc.actions)
				}
				body := rule(transformNamesRuleID, uri, tc.actions)
				if tc.kind == "chain" {
					body = strings.TrimSuffix(body, `"`) + ",chain\"\n" +
						fmt.Sprintf(`SecRule REQUEST_URI "@contains %s" "status:451,chain"`, uri) + "\n" +
						fmt.Sprintf(`SecRule REQUEST_URI "@contains %s" "status:503"`, uri)
				}
				return body
			}
			for _, step := range []struct{ method, path, uri string }{
				{http.MethodPost, "/api/v1/rules", "/round59/blocked"},
				{http.MethodPut, "/api/v1/rules/" + transformNamesRuleID, "/round59/updated"},
			} {
				body := content(step.uri)
				f.request(t, step.method, step.path, transformNamesRuleID, body, f.token, http.StatusOK)
				assertStatusValidationDecision(t, f, step.uri, tc.verdict, tc.status)
				cleanAction, cleanStatus := "", 0
				if tc.kind == "action" {
					cleanAction, cleanStatus = tc.verdict, tc.status
				}
				assertStatusValidationDecision(t, f, "/round59/clean", cleanAction, cleanStatus)
				if got := f.snapshot(t).files["v1-"+transformNamesRuleID+".conf"]; got != body {
					t.Errorf("accepted status source not persisted: got=%q want=%q", got, body)
				}
			}
			if tc.kind != "action" {
				assertStatusValidationDecision(t, f, "/round59/blocked", "", 0)
			}
		})
	}

	type badCase struct {
		name  string
		line  int
		build func(string) string
	}
	var cases []badCase
	for _, tc := range []struct{ name, actions string }{
		{"empty", "deny,status:"},
		{"missing_colon", "deny,status"},
		{"below_boundary", "deny,status:399"},
		{"above_boundary", "deny,status:600"},
		{"zero", "deny,status:0"},
		{"negative", "deny,status:-403"},
		{"fraction", "deny,status:403.5"},
		{"numeric_suffix", "deny,status:403junk"},
		{"macro", "deny,status:%{tx.code}"},
		{"overflow", "deny,status:999999999999999999999999999999"},
		{"hex", "deny,status:0x193"},
		{"quoted_leading_space", "deny,status:' 403'"},
		{"quoted_trailing_space", "deny,status:'403 '"},
		{"valid_first_invalid_later", "deny,status:403,status:200"},
		{"invalid_first_valid_later", "deny,status:bad,status:403"},
		{"inline_deny_below_boundary", "deny:399"},
		{"inline_block_above_boundary", "block:600"},
		{"inline_drop_nonnumeric", "drop:nope"},
		{"inline_deny_empty_prefix", "deny:status:"},
		{"inline_block_uppercase_prefix", "block:STATUS:503"},
		{"inline_drop_suffix", "drop:status:403junk"},
		{"inline_invalid_overridden", "deny:200,status:403"},
		{"explicit_invalid_overridden", "status:200,deny:403"},
	} {
		cases = append(cases, badCase{tc.name, 3, func(id string) string {
			return "# status source location\n\n" + rule(id, "/round59/replacement", tc.actions)
		}})
	}
	for _, actions := range []string{"deny,status:", "status:200,status:403,pass", "drop:status:"} {
		cases = append(cases, badCase{"secaction/" + actions, 3, func(id string) string {
			return "# SecAction status source location\n\n" + action(id, actions)
		}})
	}
	for position, name := range []string{"root", "middle", "tail"} {
		for _, actions := range []string{"status:200,status:403", "deny:status:,status:503"} {
			cases = append(cases, badCase{"chain/" + name + "/" + actions, position + 3, func(id string) string {
				rows := []string{
					strings.TrimSuffix(rule(id, "/round59/replacement", "deny,status:403"), `"`) + `,chain"`,
					`SecRule REQUEST_URI "@contains /round59/replacement" "chain"`,
					`SecRule REQUEST_URI "@contains /round59/replacement" "t:none"`,
				}
				rows[position] = strings.TrimSuffix(rows[position], `"`) + "," + actions + `"`
				return "# chain status source location\n\n" + strings.Join(rows, "\n")
			}})
		}
	}
	for index, tc := range cases {
		for _, operation := range []string{"create", "update"} {
			t.Run("reject/"+tc.name+"/"+operation, func(t *testing.T) {
				f := newTransformNamesHTTPFixture(t)
				f.request(t, http.MethodPost, "/api/v1/rules", transformNamesRuleID, valid, f.token, http.StatusOK)
				assertStatusValidationDecision(t, f, "/round59/blocked", "deny", 403)
				id, method, path := fmt.Sprint(100015901+index), http.MethodPost, "/api/v1/rules"
				if operation == "update" {
					id, method, path = transformNamesRuleID, http.MethodPut, "/api/v1/rules/"+transformNamesRuleID
				}
				before := f.snapshot(t)
				response := f.request(t, method, path, id, tc.build(id), f.token, http.StatusBadRequest)
				for _, want := range []string{"invalid rule syntax", "invalid status action:", fmt.Sprintf("v1-%s.conf:%d:", id, tc.line)} {
					if !strings.Contains(response, want) {
						t.Errorf("missing status diagnostic %q: %s", want, response)
					}
				}
				if strings.Contains(response, "exactly one root") {
					t.Errorf("status error hidden by managed root restriction: %s", response)
				}
				f.assertUnchanged(t, before)
				assertStatusValidationDecision(t, f, "/round59/blocked", "deny", 403)
				assertStatusValidationDecision(t, f, "/round59/clean", "", 0)
				assertStatusValidationDecision(t, f, "/round59/replacement", "", 0)
			})
		}
	}
	t.Run("unauthorized_before_status_validation", func(t *testing.T) {
		f := newTransformNamesHTTPFixture(t)
		f.request(t, http.MethodPost, "/api/v1/rules", transformNamesRuleID, valid, f.token, http.StatusOK)
		for _, method := range []string{http.MethodPost, http.MethodPut} {
			for _, actions := range []string{"deny,status:451", "deny,status:200"} {
				id, path := "100015999", "/api/v1/rules"
				if method == http.MethodPut {
					id, path = transformNamesRuleID, "/api/v1/rules/"+transformNamesRuleID
				}
				before := f.snapshot(t)
				response := f.request(t, method, path, id, rule(id, "/round59/replacement", actions), "", http.StatusUnauthorized)
				if strings.Contains(response, "invalid status action:") {
					t.Errorf("unauthorized request reached status validation: %s", response)
				}
				f.assertUnchanged(t, before)
				assertStatusValidationDecision(t, f, "/round59/blocked", "deny", 403)
				assertStatusValidationDecision(t, f, "/round59/replacement", "", 0)
			}
		}
	})
}

func assertStatusValidationDecision(t *testing.T, f *transformNamesHTTPFixture, uri, wantAction string, wantStatus int) {
	t.Helper()
	for _, mode := range []string{"Evaluate", "Detect"} {
		transaction := tx.New()
		if err := transaction.Populate(httptest.NewRequest(http.MethodGet, "http://example.test"+uri, nil), "demo", "", nil, 1024); err != nil {
			t.Fatal(err)
		}
		if mode == "Evaluate" {
			f.rt.Engine().Evaluate(transaction, 1)
		} else {
			f.rt.Engine().Detect(transaction, 1, nil)
		}
		found := false
		for _, finding := range transaction.Findings() {
			found = found || finding.RuleID == transformNamesRuleID
		}
		wantFinding := wantAction != "" || wantStatus != 0
		if transaction.Status != wantStatus || transaction.Action != wantAction || found != wantFinding {
			t.Errorf("%s uri=%q action=%q status=%d managed_finding=%v want=(%q,%d,%v) findings=%+v", mode, uri, transaction.Action, transaction.Status, found, wantAction, wantStatus, wantFinding, transaction.Findings())
		}
	}
}
