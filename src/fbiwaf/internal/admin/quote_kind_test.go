package admin

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"fbiwaf/internal/tx"
)

// The following TX condition makes preserved comma-bearing setvar text part of
// the live deny decision, while the root finding exposes the exact msg value.
func TestV1QuoteKindHTTP(t *testing.T) {
	for index, tc := range []struct {
		name, wrapper, literal, value string
	}{
		{"bracket_double", "bracket", `"can't,unknown"`, "can't,unknown"},
		{"bracket_single", "bracket", `'say "hi,unknown"'`, `say "hi,unknown"`},
		{"double_outer", "double", `'say "hi,unknown"'`, `say "hi,unknown"`},
		{"single_outer", "single", `"can't,unknown"`, "can't,unknown"},
		{"escaped_single", "bracket", `'a\'b,unknown text'`, "a'b,unknown text"},
		{"escaped_double", "bracket", `"a\"b,unknown text"`, `a"b,unknown text`},
	} {
		build := func(id, uri string, outsideUnknown bool) string {
			actions := fmt.Sprintf("ID:%s,PhAsE:1,PaSs,NoScOrE,MsG:%s,SeTvAr:tx.copy=%s", id, tc.literal, tc.literal)
			if outsideUnknown {
				actions += ",unknown"
			}
			switch tc.wrapper {
			case "bracket":
				actions = "[" + actions + "]"
			case "double":
				actions = `"` + strings.ReplaceAll(actions, `"`, `\"`) + `"`
			case "single":
				actions = `'` + strings.ReplaceAll(actions, `'`, `\'`) + `'`
			}
			return "# quote kind source location\n\n" + fmt.Sprintf("SecRule REQUEST_URI \"@streq %s\" %s", uri, actions)
		}
		for _, operation := range []string{"create", "update"} {
			t.Run("valid/"+tc.name+"/"+operation, func(t *testing.T) {
				f := newTransformNamesHTTPFixture(t)
				txGuard := fmt.Sprintf("SecRule TX:copy %s \"id:10001560,phase:2,DeNy,StAtUs:403\"", strconv.Quote("@streq "+tc.value))
				f.request(t, http.MethodPost, "/api/v1/rules", "10001560", txGuard, f.token, http.StatusOK)
				if operation == "update" {
					old := fmt.Sprintf(`SecRule REQUEST_URI "@streq /round53/old" "id:%s,phase:1,deny,status:403"`, transformNamesRuleID)
					f.request(t, http.MethodPost, "/api/v1/rules", transformNamesRuleID, old, f.token, http.StatusOK)
					assertRuleArityDecision(t, f, "/round53/old", http.StatusForbidden)
				}
				method, path := http.MethodPost, "/api/v1/rules"
				if operation == "update" {
					method, path = http.MethodPut, "/api/v1/rules/"+transformNamesRuleID
				}
				content := build(transformNamesRuleID, "/round53/blocked", false)
				f.request(t, method, path, transformNamesRuleID, content, f.token, http.StatusOK)
				assertQuoteKindDecision(t, f, "/round53/blocked", tc.value, true)
				assertQuoteKindDecision(t, f, "/round53/clean", "", false)
				assertQuoteKindDecision(t, f, "/round53/old", "", false)
				if got := f.snapshot(t).files["v1-"+transformNamesRuleID+".conf"]; got != content {
					t.Errorf("quote-bearing rule not persisted exactly: got=%q want=%q", got, content)
				}
			})
			t.Run("reject_outside_unknown/"+tc.name+"/"+operation, func(t *testing.T) {
				f := newTransformNamesHTTPFixture(t)
				guard := fmt.Sprintf(`SecRule REQUEST_URI "@streq /round53/guard" "id:%s,phase:1,deny,status:403"`, transformNamesRuleID)
				f.request(t, http.MethodPost, "/api/v1/rules", transformNamesRuleID, guard, f.token, http.StatusOK)
				id, method, path := fmt.Sprint(10001561+index), http.MethodPost, "/api/v1/rules"
				if operation == "update" {
					id, method, path = transformNamesRuleID, http.MethodPut, "/api/v1/rules/"+transformNamesRuleID
				}
				before := f.snapshot(t)
				response := f.request(t, method, path, id, build(id, "/round53/replacement", true), f.token, http.StatusBadRequest)
				for _, want := range []string{"invalid rule syntax", "unsupported action", "unknown", fmt.Sprintf("v1-%s.conf:3:", id)} {
					if !strings.Contains(response, want) {
						t.Errorf("missing outside-argument action diagnostic %q: %s", want, response)
					}
				}
				f.assertUnchanged(t, before)
				assertRuleArityDecision(t, f, "/round53/guard", http.StatusForbidden)
				assertRuleArityDecision(t, f, "/round53/replacement", 0)
			})
		}
	}
	for _, method := range []string{http.MethodPost, http.MethodPut} {
		t.Run("unauthorized/"+method, func(t *testing.T) {
			f := newTransformNamesHTTPFixture(t)
			path := "/api/v1/rules"
			if method == http.MethodPut {
				path += "/" + transformNamesRuleID
			}
			before := f.snapshot(t)
			f.request(t, method, path, transformNamesRuleID, `SecAction [id:10001440,msg:"can't,unknown",pass]`, "", http.StatusUnauthorized)
			f.assertUnchanged(t, before)
		})
	}
}

func assertQuoteKindDecision(t *testing.T, f *transformNamesHTTPFixture, uri, value string, matched bool) {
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
		phaseOne := transaction.Findings()
		if matched && (transaction.GetTX("copy") != value || transaction.Msg != value || len(phaseOne) != 1 || phaseOne[0].Message != value || phaseOne[0].RuleID != transformNamesRuleID) {
			t.Errorf("%s phase1 exact text lost: TX:copy=%q msg=%q findings=%+v", mode, transaction.GetTX("copy"), transaction.Msg, phaseOne)
		}
		if mode == "Evaluate" {
			f.rt.Engine().Evaluate(transaction, 2)
		} else {
			f.rt.Engine().Detect(transaction, 2, nil)
		}
		wantStatus, wantFindings := 0, 0
		if matched {
			wantStatus, wantFindings = http.StatusForbidden, 2
		}
		findings := transaction.Findings()
		t.Logf("%s uri=%q status=%d want=%d TX:copy=%q msg=%q findings=%+v", mode, uri, transaction.Status, wantStatus, transaction.GetTX("copy"), transaction.Msg, findings)
		if transaction.Status != wantStatus || transaction.GetTX("copy") != value || len(findings) != wantFindings {
			t.Errorf("%s unexpected decision or text: status=%d TX:copy=%q findings=%+v", mode, transaction.Status, transaction.GetTX("copy"), findings)
		}
		if matched && (transaction.Action != "deny" || len(findings) != 2 || findings[0].Message != value || findings[0].RuleID != transformNamesRuleID || findings[1].RuleID != "10001560") {
			t.Errorf("%s quote-bearing text or deny lost: action=%q msg=%q findings=%+v", mode, transaction.Action, transaction.Msg, findings)
		}
	}
}
