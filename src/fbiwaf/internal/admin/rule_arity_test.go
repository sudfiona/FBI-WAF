package admin

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"fbiwaf/internal/tx"
)

// Exercise the authenticated HTTP boundary before a malformed candidate can
// replace either persisted state or the engine serving existing requests.
func TestV1RuleArityHTTP(t *testing.T) {
	rule := func(id, uri string, bracket bool) string {
		actions := fmt.Sprintf("id:%s,phase:1,deny,status:403,t:none", id)
		if bracket {
			actions = "[" + actions + "]"
		} else {
			actions = `"` + actions + `"`
		}
		return fmt.Sprintf(`SecRule REQUEST_URI "@contains %s" %s`, uri, actions)
	}
	action := func(id string, bracket bool) string {
		actions := fmt.Sprintf("id:%s,phase:1,pass,nolog,setvar:tx.round51=1", id)
		if bracket {
			return "SecAction [" + actions + "]"
		}
		return `SecAction "` + actions + `"`
	}
	valid := rule(transformNamesRuleID, "/round51/blocked", false)

	for _, directive := range []string{"secrule", "secaction"} {
		for _, bracket := range []bool{false, true} {
			t.Run(fmt.Sprintf("control/%s/bracket_%v", directive, bracket), func(t *testing.T) {
				f := newTransformNamesHTTPFixture(t)
				content := func(uri string) string {
					line := rule(transformNamesRuleID, uri, bracket)
					if directive == "secaction" {
						line = action(transformNamesRuleID, bracket)
					}
					return "# whole-line comment remains valid\n\n" + line + " \t \t\n# trailing whole-line comment\n"
				}
				created := content("/round51/blocked")
				f.request(t, http.MethodPost, "/api/v1/rules", transformNamesRuleID, created, f.token, http.StatusOK)
				want := 0
				if directive == "secrule" {
					want = http.StatusForbidden
				}
				assertRuleArityDecision(t, f, "/round51/blocked", want)
				assertRuleArityDecision(t, f, "/round51/clean", 0)
				updated := content("/round51/updated")
				f.request(t, http.MethodPut, "/api/v1/rules/"+transformNamesRuleID, transformNamesRuleID, updated, f.token, http.StatusOK)
				assertRuleArityDecision(t, f, "/round51/updated", want)
				assertRuleArityDecision(t, f, "/round51/blocked", 0)
				assertRuleArityDecision(t, f, "/round51/clean", 0)
				if got := f.snapshot(t).files["v1-"+transformNamesRuleID+".conf"]; got != updated {
					t.Errorf("valid content not persisted: got=%q want=%q", got, updated)
				}
			})
		}
	}

	type badCase struct {
		name  string
		build func(string) string
		line  int
	}
	var cases []badCase
	for _, directive := range []string{"secrule", "secaction"} {
		for _, suffix := range []struct{ name, text string }{
			{"quoted_token", ` "extra"`},
			{"bare_token", " extra"},
			{"adjacent_bare", "extra"},
			{"adjacent_quote", `"extra"`},
			{"inline_comment", " # not a whole-line comment"},
			{"second_directive", ` SecAction "phase:1,pass,nolog"`},
			{"unterminated_quote", ` "unterminated`},
		} {
			cases = append(cases, badCase{directive + "/" + suffix.name, func(id string) string {
				line := rule(id, "/round51/replacement", false)
				if directive == "secaction" {
					line = action(id, false)
				}
				return "# source line control\n\n" + line + suffix.text
			}, 3})
		}
		cases = append(cases, badCase{directive + "/bracket_extra", func(id string) string {
			line := rule(id, "/round51/replacement", true)
			if directive == "secaction" {
				line = action(id, true)
			}
			return "# bracket action control\n\n" + line + " extra"
		}, 3})
		cases = append(cases, badCase{directive + "/adjacent_bracket_bare", func(id string) string {
			line := rule(id, "/round51/replacement", true)
			if directive == "secaction" {
				line = action(id, true)
			}
			return "# bracket action control\n\n" + line + "extra"
		}, 3})
	}
	cases = append(cases,
		badCase{"chain_child", func(id string) string {
			return fmt.Sprintf("SecRule REQUEST_URI \"@contains /round51/replacement\" \"id:%s,phase:1,deny,status:403,chain\"\nSecRule REQUEST_URI \"@contains /round51/replacement\" \"t:none\" extra", id)
		}, 2},
		badCase{"chain_root", func(id string) string {
			return fmt.Sprintf("SecRule REQUEST_URI \"@contains /round51/replacement\" \"id:%s,phase:1,deny,status:403,chain\" extra\nSecRule REQUEST_URI \"@contains /round51/replacement\" \"t:none\"", id)
		}, 1},
		badCase{"continuation_secrule", func(id string) string {
			return "# source line control\n\nSecRule REQUEST_URI \\\n\"@contains /round51/replacement\" \\\n" + fmt.Sprintf(`"id:%s,phase:1,deny,status:403,t:none" extra`, id)
		}, 3},
		badCase{"continuation_secaction", func(id string) string {
			return "# source line control\n\nSecAction \\\n" + fmt.Sprintf(`"id:%s,phase:1,pass,nolog" "unterminated`, id)
		}, 3},
	)

	for index, tc := range cases {
		for _, operation := range []string{"create", "update"} {
			t.Run("reject/"+tc.name+"/"+operation, func(t *testing.T) {
				f := newTransformNamesHTTPFixture(t)
				f.request(t, http.MethodPost, "/api/v1/rules", transformNamesRuleID, valid, f.token, http.StatusOK)
				assertRuleArityDecision(t, f, "/round51/blocked", http.StatusForbidden)
				assertRuleArityDecision(t, f, "/round51/clean", 0)
				id, method, path := fmt.Sprint(10001511+index), http.MethodPost, "/api/v1/rules"
				if operation == "update" {
					id, method, path = transformNamesRuleID, http.MethodPut, "/api/v1/rules/"+transformNamesRuleID
				}
				before := f.snapshot(t)
				response := f.request(t, method, path, id, tc.build(id), f.token, http.StatusBadRequest)
				for _, want := range []string{"invalid rule syntax", "unexpected trailing input", fmt.Sprintf("v1-%s.conf:%d:", id, tc.line)} {
					if !strings.Contains(response, want) {
						t.Errorf("missing explicit arity diagnostic %q: %s", want, response)
					}
				}
				f.assertUnchanged(t, before)
				assertRuleArityDecision(t, f, "/round51/blocked", http.StatusForbidden)
				assertRuleArityDecision(t, f, "/round51/clean", 0)
				assertRuleArityDecision(t, f, "/round51/replacement", 0)
			})
		}
	}
}

func assertRuleArityDecision(t *testing.T, f *transformNamesHTTPFixture, uri string, want int) {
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
		t.Logf("%s uri=%q status=%d want=%d findings=%+v", mode, uri, transaction.Status, want, transaction.Findings())
		if transaction.Status != want {
			t.Errorf("%s uri=%q status=%d want=%d findings=%+v", mode, uri, transaction.Status, want, transaction.Findings())
		}
	}
}
