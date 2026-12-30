package admin

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"fbiwaf/internal/tx"
)

// Keep the phase contract at the authenticated mutation boundary. Every candidate
// is one root (possibly chained), so neither acceptance nor rejection can be
// explained by the managed API's separate multiple-root restriction.
func TestV1PhaseValidationHTTP(t *testing.T) {
	rule := func(id, uri, phases string) string {
		return fmt.Sprintf(`SecRule REQUEST_URI "@contains %s" "id:%s,deny,status:403,t:none%s"`, uri, id, phases)
	}
	action := func(id, phases string) string {
		return fmt.Sprintf(`SecAction "id:%s,deny,status:403,nolog%s"`, id, phases)
	}
	valid := rule(transformNamesRuleID, "/round58/blocked", ",phase:1")

	// These literal expectations are fixed from the phase contract, independently
	// of ParseFile and the implementation's integer parsing/selection helpers.
	controls := []struct {
		name, phases string
		phase        int
	}{
		{"phase_1", ",phase:1", 1},
		{"phase_2", ",phase:2", 2},
		{"phase_3", ",phase:3", 3},
		{"phase_4", ",phase:4", 4},
		{"default_2", "", 2},
		{"mixed_case", ",PhAsE:3", 3},
		{"plus_one", ",phase:+1", 1},
		{"leading_zero", ",phase:01", 1},
		{"equivalent_plus01", ",phase:+01", 1},
		{"many_leading_zeroes", ",phase:000004", 4},
		{"quoted_integer", ",phase:'2'", 2},
		{"outer_space", ", phase : 3 ", 3},
		{"first_valid_wins", ",phase:2,phase:4,phase:+01", 2},
	}
	for _, directive := range []string{"secrule", "secaction"} {
		for _, tc := range controls {
			t.Run("control/"+directive+"/"+tc.name, func(t *testing.T) {
				f := newTransformNamesHTTPFixture(t)
				content := func(uri string) string {
					if directive == "secaction" {
						return action(transformNamesRuleID, tc.phases)
					}
					return rule(transformNamesRuleID, uri, tc.phases)
				}
				created := content("/round58/blocked")
				f.request(t, http.MethodPost, "/api/v1/rules", transformNamesRuleID, created, f.token, http.StatusOK)
				assertPhaseValidationItem(t, f, tc.phase)
				assertPhaseValidationDecision(t, f, "/round58/blocked", tc.phase)
				cleanPhase := 0
				if directive == "secaction" {
					cleanPhase = tc.phase
				}
				assertPhaseValidationDecision(t, f, "/round58/clean", cleanPhase)
				updated := content("/round58/updated")
				f.request(t, http.MethodPut, "/api/v1/rules/"+transformNamesRuleID, transformNamesRuleID, updated, f.token, http.StatusOK)
				assertPhaseValidationItem(t, f, tc.phase)
				assertPhaseValidationDecision(t, f, "/round58/updated", tc.phase)
				assertPhaseValidationDecision(t, f, "/round58/blocked", cleanPhase)
				if got := f.snapshot(t).files["v1-"+transformNamesRuleID+".conf"]; got != updated {
					t.Errorf("valid phase update not persisted: got=%q want=%q", got, updated)
				}
			})
		}
	}
	for _, tc := range []struct {
		name, phases string
		phase        int
	}{
		{"explicit_starter", ",phase:1,phase:2", 1},
		{"default_starter", "", 2},
	} {
		t.Run("control/chain/"+tc.name, func(t *testing.T) {
			f := newTransformNamesHTTPFixture(t)
			content := func(uri string) string {
				return strings.TrimSuffix(rule(transformNamesRuleID, uri, tc.phases), `"`) + ",chain\"\n" +
					fmt.Sprintf("SecRule REQUEST_URI \"@contains %s\" \"phase:4,chain\"\nSecRule REQUEST_URI \"@contains %s\" \"phase:3\"", uri, uri)
			}
			for _, step := range []struct{ method, path, uri string }{
				{http.MethodPost, "/api/v1/rules", "/round58/blocked"},
				{http.MethodPut, "/api/v1/rules/" + transformNamesRuleID, "/round58/updated"},
			} {
				body := content(step.uri)
				f.request(t, step.method, step.path, transformNamesRuleID, body, f.token, http.StatusOK)
				assertPhaseValidationItem(t, f, tc.phase)
				assertPhaseValidationDecision(t, f, step.uri, tc.phase)
				assertPhaseValidationDecision(t, f, "/round58/clean", 0)
				if got := f.snapshot(t).files["v1-"+transformNamesRuleID+".conf"]; got != body {
					t.Errorf("valid chain phase content not persisted: got=%q want=%q", got, body)
				}
			}
			assertPhaseValidationDecision(t, f, "/round58/blocked", 0)
		})
	}

	type badCase struct {
		name  string
		line  int
		build func(string) string
	}
	var cases []badCase
	for _, directive := range []string{"secrule", "secaction"} {
		for _, tc := range []struct{ name, phases string }{
			{"empty_argument", ",phase:"},
			{"missing_colon", ",phase"},
			{"zero", ",phase:0"},
			{"negative", ",phase:-1"},
			{"above_four", ",phase:5"},
			{"fraction", ",phase:1.5"},
			{"nonnumeric", ",phase:request"},
			{"macro", ",phase:%{tx.phase}"},
			{"overflow", ",phase:999999999999999999999999999999999999"},
			{"quoted_leading_space", ",phase:' 1'"},
			{"quoted_trailing_space", ",phase:'1 '"},
			{"quoted_inner_space", ",phase:'1 2'"},
			{"hex", ",phase:0x1"},
			{"valid_first_invalid_later", ",phase:1,phase:0"},
			{"invalid_first_valid_later", ",phase:bad,phase:1"},
		} {
			cases = append(cases, badCase{directive + "/" + tc.name, 3, func(id string) string {
				line := rule(id, "/round58/replacement", tc.phases)
				if directive == "secaction" {
					line = action(id, tc.phases)
				}
				return "# phase source location\n\n" + line
			}})
		}
	}
	for position, name := range []string{"root", "middle", "tail"} {
		for _, tc := range []struct{ name, phases string }{
			{"invalid", ",phase:0"},
			{"valid_first_invalid_later", ",PhAsE:+01,phase:5"},
		} {
			cases = append(cases, badCase{"chain/" + name + "/" + tc.name, position + 3, func(id string) string {
				rows := []string{
					strings.TrimSuffix(rule(id, "/round58/replacement", ""), `"`) + `,chain"`,
					`SecRule REQUEST_URI "@contains /round58/replacement" "chain"`,
					`SecRule REQUEST_URI "@contains /round58/replacement" "t:none"`,
				}
				rows[position] = strings.TrimSuffix(rows[position], `"`) + tc.phases + `"`
				return "# chain phase source location\n\n" + strings.Join(rows, "\n")
			}})
		}
	}
	for index, tc := range cases {
		for _, operation := range []string{"create", "update"} {
			t.Run("reject/"+tc.name+"/"+operation, func(t *testing.T) {
				f := newTransformNamesHTTPFixture(t)
				f.request(t, http.MethodPost, "/api/v1/rules", transformNamesRuleID, valid, f.token, http.StatusOK)
				assertPhaseValidationDecision(t, f, "/round58/blocked", 1)
				assertPhaseValidationDecision(t, f, "/round58/clean", 0)
				id, method, path := fmt.Sprint(100015801+index), http.MethodPost, "/api/v1/rules"
				if operation == "update" {
					id, method, path = transformNamesRuleID, http.MethodPut, "/api/v1/rules/"+transformNamesRuleID
				}
				before := f.snapshot(t)
				response := f.request(t, method, path, id, tc.build(id), f.token, http.StatusBadRequest)
				for _, want := range []string{"invalid rule syntax", "invalid phase action:", fmt.Sprintf("v1-%s.conf:%d:", id, tc.line)} {
					if !strings.Contains(response, want) {
						t.Errorf("missing phase diagnostic %q: %s", want, response)
					}
				}
				if strings.Contains(response, "exactly one root") {
					t.Errorf("candidate rejected by root count instead of phase validation: %s", response)
				}
				f.assertUnchanged(t, before)
				assertPhaseValidationDecision(t, f, "/round58/blocked", 1)
				assertPhaseValidationDecision(t, f, "/round58/clean", 0)
				assertPhaseValidationDecision(t, f, "/round58/replacement", 0)
			})
		}
	}

	t.Run("unauthorized_before_phase_validation", func(t *testing.T) {
		f := newTransformNamesHTTPFixture(t)
		f.request(t, http.MethodPost, "/api/v1/rules", transformNamesRuleID, valid, f.token, http.StatusOK)
		for _, operation := range []string{"create", "update"} {
			for _, phases := range []string{",phase:4", ",phase:0"} {
				id, method, path := "100015899", http.MethodPost, "/api/v1/rules"
				if operation == "update" {
					id, method, path = transformNamesRuleID, http.MethodPut, "/api/v1/rules/"+transformNamesRuleID
				}
				before := f.snapshot(t)
				response := f.request(t, method, path, id, rule(id, "/round58/replacement", phases), "", http.StatusUnauthorized)
				if strings.Contains(response, "invalid phase action:") {
					t.Errorf("unauthenticated mutation reached phase validation: %s", response)
				}
				f.assertUnchanged(t, before)
				assertPhaseValidationDecision(t, f, "/round58/blocked", 1)
				assertPhaseValidationDecision(t, f, "/round58/replacement", 0)
			}
		}
	})
}

func assertPhaseValidationItem(t *testing.T, f *transformNamesHTTPFixture, want int) {
	t.Helper()
	count := 0
	for _, item := range f.rt.Engine().Items("", "", 0) {
		if item.ID == transformNamesRuleID {
			count++
			if item.Phase != want {
				t.Errorf("managed Items phase=%d want=%d item=%+v", item.Phase, want, item)
			}
		}
	}
	if count != 1 {
		t.Errorf("managed Items count=%d want=1", count)
	}
}

func assertPhaseValidationDecision(t *testing.T, f *transformNamesHTTPFixture, uri string, matchPhase int) {
	t.Helper()
	for _, mode := range []string{"Evaluate", "Detect"} {
		for phase := 1; phase <= 4; phase++ {
			transaction := tx.New()
			if err := transaction.Populate(httptest.NewRequest(http.MethodGet, "http://example.test"+uri, nil), "demo", "", nil, 1024); err != nil {
				t.Fatal(err)
			}
			if mode == "Evaluate" {
				f.rt.Engine().Evaluate(transaction, phase)
			} else {
				f.rt.Engine().Detect(transaction, phase, nil)
			}
			want := 0
			if phase == matchPhase {
				want = http.StatusForbidden
			}
			if transaction.Status != want {
				t.Errorf("%s phase=%d uri=%q status=%d want=%d findings=%+v", mode, phase, uri, transaction.Status, want, transaction.Findings())
			}
		}
	}
}
