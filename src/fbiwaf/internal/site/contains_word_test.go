package site

import (
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
	"fbiwaf/internal/fusion"
	"fbiwaf/internal/rules"
)

func TestContainsWordGateway(t *testing.T) {
	// ModSecurity 98f35453fc7e555bf7e2a1ed663e4b908bbada55 contains_word.cc: exact bytes, runtime macros, and only ASCII letters reject an adjacent match.
	// Controls surround each candidate. Empty-target controls omit token, since every present value matches.
	requests, expectedHits, hits := 0, 0, 0
	defer func() {
		t.Logf("containsWord gateway: fixtures=36 modes=2 HTTP requests=%d expected_hits=%d actual_403=%d", requests, expectedHits, hits)
	}()
	for _, fixture := range []struct {
		name, operator, input, target, expanded, transform string
		match, negate, missing                             bool
	}{
		{"exact", "containsWord", "token", "token", "token", "", true, false, false},
		{"punctuation", "containsword", "(token)", "token", "token", "", true, false, false},
		{"case_sensitive", "containsWord", "Token", "token", "token", "", false, false, false},
		{"left_lower_letter", "containsWord", "xtoken", "token", "token", "", false, false, false},
		{"left_upper_letter", "containsWord", "Ztoken", "token", "token", "", false, false, false},
		{"right_lower_letter", "containsWord", "tokenx", "token", "token", "", false, false, false},
		{"right_upper_letter", "containsWord", "tokenZ", "token", "token", "", false, false, false},
		{"both_letters", "containsWord", "xtokenz", "token", "token", "", false, false, false},
		{"digits_are_boundaries", "containsWord", "1token2", "token", "token", "", true, false, false},
		{"underscore_boundaries", "containsWord", "_token_", "token", "token", "", true, false, false},
		{"unicode_boundaries", "containsWord", "界token您", "token", "token", "", true, false, false},
		{"unicode_target", "containsWord", "(界您)", "界您", "界您", "", true, false, false},
		{"unicode_case_exact", "containsWord", "ä", "Ä", "Ä", "", false, false, false},
		{"nul_boundaries", "containsWord", "00746f6b656e00", "token", "token", ",t:hexDecode", true, false, false},
		{"highbyte_boundaries", "containsWord", "ff746f6b656efe", "token", "token", ",t:hexDecode", true, false, false},
		{"nul_inside_literal", "containsWord", "2041004220", "A\x00B", "A\x00B", ",t:hexDecode", true, false, false},
		{"nul_not_discarded", "containsWord", "2041004220", "AB", "AB", ",t:hexDecode", false, false, false},
		{"later_valid_occurrence", "containsWord", "xtoken tokenz (token)", "token", "token", "", true, false, false},
		{"all_occurrences_invalid", "containsWord", "xtoken tokenz", "token", "token", "", false, false, false},
		{"overlap_later_valid", "containsWord", "a.a.a.", "a.a.", "a.a.", "", true, false, false},
		{"literal_regex", "containsWord", "(.*[x])", ".*[x]", ".*[x]", "", true, false, false},
		{"regex_not_interpreted", "containsWord", "xxxx", ".*[x]", ".*[x]", "", false, false, false},
		{"punctuation_target_exact", "containsWord", "://", "://", "://", "", true, false, false},
		{"punctuation_target_letter_reject", "containsWord", "a://", "://", "://", "", false, false, false},
		{"empty_input", "containsWord", "", "token", "token", "", false, false, false},
		{"empty_target", "containsWord", "token", "", "", "", true, false, false},
		{"both_empty", "containsWord", "", "", "", "", true, false, false},
		{"runtime_args_dot", "containsWord", "(token)", "%{ARGS.needle}", "token", "", true, false, false},
		{"runtime_args_colon", "containsWord", "_token_", "%{ARGS:needle}", "token", "", true, false, false},
		{"macro_literal_false", "containsWord", "%{ARGS:needle}", "%{ARGS:needle}", "token", "", false, false, false},
		{"missing_macro_empty", "containsWord", "anything", "%{tx.missing}", "", "", true, false, false},
		{"negation_true", "containsWord", "xtoken", "token", "token", "", true, true, false},
		{"negation_false", "containsWord", "_token_", "token", "token", "", false, true, false},
		{"negation_empty_target", "containsWord", "token", "", "", "", false, true, false},
		{"missing_variable", "containsWord", "token", "token", "token", "", false, false, true},
		{"missing_variable_negated", "containsWord", "token", "token", "token", "", false, true, true},
	} {
		for _, fused := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/fusion_%t", fixture.name, fused), func(t *testing.T) {
				var calls atomic.Int32
				origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					body, err := io.ReadAll(r.Body)
					if err != nil {
						t.Error(err)
					}
					_, _ = io.WriteString(w, r.Proto+"\n"+r.RequestURI+"\n"+string(body))
				}))
				t.Cleanup(origin.Close)
				logger, err := audit.New(t.TempDir(), 1, 100, false)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = logger.Close() })
				op := "@" + fixture.operator
				if fixture.negate {
					op = "!" + op
				}
				body := fmt.Sprintf(`SecRule ARGS:token "%s %s" "id:918240,phase:2,t:none%s,deny,status:403,log,msg:'containsWord gateway fixture',severity:'CRITICAL'"`, op, fixture.target, fixture.transform)
				engine := rules.New(rules.Options{})
				engine.Load(map[string]string{"contains-word.conf": body})
				if errs := engine.Stats().Errors; len(errs) != 0 {
					t.Fatal(errs)
				}
				var policy *fusion.Policy
				if fused {
					p := fusion.DefaultPolicy()
					p.EnableSemantic, p.AutoBanTTLSec = false, 0
					policy = &p
				}
				rt := New(&config.Config{Mode: "block", Sites: []config.Site{{ID: "contains-word", Domains: []string{"*"}, Upstream: origin.URL, Fusion: policy}}}, engine, logger)
				t.Cleanup(rt.Close)
				gateway := httptest.NewServer(rt)
				t.Cleanup(gateway.Close)
				client := gateway.Client()
				client.Timeout = 5 * time.Second
				wantEvents := make(map[string]bool)
				for _, form := range []bool{false, true} {
					candidate := fixture.input
					needle := "token"
					if form && strings.Contains(fixture.target, "needle}") {
						needle = "fresh"
						if fixture.name != "macro_literal_false" {
							candidate = strings.ReplaceAll(candidate, "token", needle)
						}
					}
					beforeMiss, afterMiss := "A"+fixture.expanded+"z", "z"+fixture.expanded+"A"
					if fixture.negate {
						beforeMiss, afterMiss = fixture.expanded, fixture.expanded
					}
					omitControls := fixture.expanded == "" && !fixture.negate
					if fixture.transform != "" {
						beforeMiss = hex.EncodeToString([]byte(beforeMiss))
						afterMiss = hex.EncodeToString([]byte(afterMiss))
					}
					for i, tc := range []struct {
						name, value string
						block       bool
					}{
						{"near_miss", beforeMiss, false}, {"candidate", candidate, fixture.match}, {"after_hit_near_miss", afterMiss, false},
					} {
						// The other argument always contains the candidate: ARGS:token isolates it.
						token := "other=" + url.QueryEscape(candidate) + "&needle=" + url.QueryEscape(needle)
						if !(omitControls && i != 1) && !(fixture.missing && i == 1) {
							token += "&token=" + url.QueryEscape(tc.value)
						}
						uri := fmt.Sprintf("/contains-word//wire/%%2e/%t/%d?keep=%%2f+%%20", form, i)
						method, wireBody := http.MethodGet, ""
						if form {
							method, wireBody = http.MethodPost, token+"&keep=%2f+%20"
						} else {
							uri += "&" + token
						}
						wantEvents[uri] = tc.block
						req, err := http.NewRequest(method, gateway.URL+uri, strings.NewReader(wireBody))
						if err != nil {
							t.Fatal(err)
						}
						if form {
							req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
						}
						before := calls.Load()
						requests++
						if tc.block {
							expectedHits++
						}
						resp, err := client.Do(req)
						if err != nil {
							t.Fatal(err)
						}
						if resp.StatusCode == http.StatusForbidden {
							hits++
						}
						got, readErr := io.ReadAll(resp.Body)
						_ = resp.Body.Close()
						wantStatus, wantCalls := http.StatusOK, before+1
						if tc.block {
							wantStatus, wantCalls = http.StatusForbidden, before
						}
						if readErr != nil || resp.StatusCode != wantStatus || calls.Load() != wantCalls {
							t.Errorf("form=%t %s value=%q: status=%d want=%d origin_calls=%d want=%d read_error=%v", form, tc.name, tc.value, resp.StatusCode, wantStatus, calls.Load(), wantCalls, readErr)
						}
						if !tc.block && resp.StatusCode == http.StatusOK && string(got) != "HTTP/1.1\n"+uri+"\n"+wireBody {
							t.Errorf("form=%t %s: forwarded request=%q want unchanged %q", form, tc.name, got, "HTTP/1.1\n"+uri+"\n"+wireBody)
						}
					}
				}
				gateway.Close()
				events := logger.Recent(100)
				if len(events) != len(wantEvents) {
					t.Fatalf("request audit count=%d want=%d", len(events), len(wantEvents))
				}
				for _, event := range events {
					block, ok := wantEvents[event.URI]
					if !ok {
						t.Errorf("unexpected audit URI: %+v", event)
						continue
					}
					delete(wantEvents, event.URI)
					if block {
						if event.RuleID != "918240" || event.ScoreOnly || event.Findings != 1 || event.Score != 5 || event.Status != 403 || (event.Action != "deny" && event.Action != "block") {
							t.Errorf("containsWord match lost single deny identity: %+v", event)
						}
					} else if event.RuleID != "" || event.Findings != 0 || event.Score != 0 || event.Status != 200 || event.Action != "pass" {
						t.Errorf("nonmatching containsWord gained detection effects: %+v", event)
					}
				}
				if len(wantEvents) != 0 {
					t.Errorf("missing request audits: %v", wantEvents)
				}
				if bans := rt.Fusion().Bans(); len(bans) != 0 {
					t.Errorf("containsWord fixture created IP bans: %+v", bans)
				}
			})
		}
	}
}
