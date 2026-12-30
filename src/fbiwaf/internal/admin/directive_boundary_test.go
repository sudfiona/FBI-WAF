package admin

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"fbiwaf/internal/tx"
)

// The HTTP boundary must surface parser preflight errors before persistence.
// Merely receiving 400 is insufficient: the older v1 line filter also returned
// 400 for some directives after the parser silently ignored them.
func TestV1DirectiveBoundaryHTTP(t *testing.T) {
	rule := func(id, uri string) string {
		return fmt.Sprintf(`SecRule REQUEST_URI "@contains %s" "id:%s,phase:1,deny,status:403,t:none"`, uri, id)
	}
	valid := rule(transformNamesRuleID, "/round50/blocked")

	t.Run("mixed_case_create_update_and_unauthorized", func(t *testing.T) {
		f := newTransformNamesHTTPFixture(t)
		mixed := strings.Replace(valid, "SecRule ", "sEcRuLe ", 1)
		before := f.snapshot(t)
		f.request(t, http.MethodPost, "/api/v1/rules", transformNamesRuleID, mixed, "", http.StatusUnauthorized)
		f.assertUnchanged(t, before)
		f.request(t, http.MethodPost, "/api/v1/rules", transformNamesRuleID, mixed, f.token, http.StatusOK)
		assertDirectiveDecision(t, f, "/round50/blocked", http.StatusForbidden)
		updated := strings.Replace(rule(transformNamesRuleID, "/round50/updated"), "SecRule ", "SECrULE ", 1)
		before = f.snapshot(t)
		f.request(t, http.MethodPut, "/api/v1/rules/"+transformNamesRuleID, transformNamesRuleID, updated, "", http.StatusUnauthorized)
		f.assertUnchanged(t, before)
		f.request(t, http.MethodPut, "/api/v1/rules/"+transformNamesRuleID, transformNamesRuleID, updated, f.token, http.StatusOK)
		assertDirectiveDecision(t, f, "/round50/updated", http.StatusForbidden)
		assertDirectiveDecision(t, f, "/round50/blocked", 0)
		if got := f.snapshot(t).files["v1-"+transformNamesRuleID+".conf"]; got != updated {
			t.Errorf("mixed-case rule not persisted: %q", got)
		}
	})

	t.Run("mixed_case_secaction_create_update", func(t *testing.T) {
		f := newTransformNamesHTTPFixture(t)
		content := fmt.Sprintf(`sEcAcTiOn "id:%s,phase:1,pass,nolog"`, transformNamesRuleID)
		f.request(t, http.MethodPost, "/api/v1/rules", transformNamesRuleID, content, f.token, http.StatusOK)
		updated := fmt.Sprintf(`SECaCTION "id:%s,phase:1,pass,nolog,setvar:tx.round50=1"`, transformNamesRuleID)
		f.request(t, http.MethodPut, "/api/v1/rules/"+transformNamesRuleID, transformNamesRuleID, updated, f.token, http.StatusOK)
		if got := f.snapshot(t).files["v1-"+transformNamesRuleID+".conf"]; got != updated {
			t.Errorf("mixed-case action not persisted: %q", got)
		}
	})

	for index, tc := range []struct {
		name, directive string
		before, chain   bool
	}{
		{"default_action_prefix_before", `SecDefaultActionOops "phase:1,deny,status:451"`, true, false},
		{"marker_after", "SecMarker ROUND50", false, false},
		{"engine_after", "SecRuleEngine Off", false, false},
		{"include_before", "Include missing-round50.conf", true, false},
		{"remove_id_after", "SecRuleRemoveById " + transformNamesRuleID, false, false},
		{"rule_prefix_after", `SecRuleOops REQUEST_URI "@contains /round50/replacement" "phase:1,pass"`, false, false},
		{"action_prefix_before", `SecActionOops "phase:1,pass,nolog"`, true, false},
		{"arbitrary_text_in_chain", "not_a_directive arbitrary text", false, true},
	} {
		for _, operation := range []string{"create", "update"} {
			t.Run(tc.name+"/"+operation, func(t *testing.T) {
				f := newTransformNamesHTTPFixture(t)
				f.request(t, http.MethodPost, "/api/v1/rules", transformNamesRuleID, valid, f.token, http.StatusOK)
				assertDirectiveDecision(t, f, "/round50/blocked", http.StatusForbidden)
				assertDirectiveDecision(t, f, "/round50/clean", 0)
				id, method, path := fmt.Sprint(10001501+index), http.MethodPost, "/api/v1/rules"
				if operation == "update" {
					id, method, path = transformNamesRuleID, http.MethodPut, "/api/v1/rules/"+transformNamesRuleID
				}
				content, line := rule(id, "/round50/replacement")+"\n"+tc.directive, 2
				if tc.before {
					content, line = "# directive boundary\n\n"+tc.directive+"\n"+rule(id, "/round50/replacement"), 3
				}
				if tc.chain {
					content = fmt.Sprintf("SecRule REQUEST_URI \"@contains /round50/replacement\" \"id:%s,phase:1,deny,chain\"\n%s\nSecRule REQUEST_URI \"@contains /round50/replacement\" \"t:none\"", id, tc.directive)
				}
				before := f.snapshot(t)
				response := f.request(t, method, path, id, content, f.token, http.StatusBadRequest)
				for _, want := range []string{"invalid rule syntax", "unsupported directive", fmt.Sprintf("v1-%s.conf:%d:", id, line)} {
					if !strings.Contains(response, want) {
						t.Errorf("missing explicit parser diagnostic %q: %s", want, response)
					}
				}
				f.assertUnchanged(t, before)
				assertDirectiveDecision(t, f, "/round50/blocked", http.StatusForbidden)
				assertDirectiveDecision(t, f, "/round50/clean", 0)
				assertDirectiveDecision(t, f, "/round50/replacement", 0)
			})
		}
	}
}

func assertDirectiveDecision(t *testing.T, f *transformNamesHTTPFixture, uri string, want int) {
	t.Helper()
	transaction := tx.New()
	if err := transaction.Populate(httptest.NewRequest(http.MethodGet, "http://example.test"+uri, nil), "demo", "", nil, 1024); err != nil {
		t.Fatal(err)
	}
	f.rt.Engine().Detect(transaction, 1, nil)
	if transaction.Status != want {
		t.Errorf("uri=%q decision=%d want=%d findings=%+v", uri, transaction.Status, want, transaction.Findings())
	}
	f.assertMatch(t, uri, want != 0)
}
