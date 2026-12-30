package site

import (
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

func TestStreqOperatorGateway(t *testing.T) {
	// streq compares every byte after transformations and runtime macro expansion.
	// eq controls remain distinct: numeric spellings and int32 overflow map alike.
	requests, expectedHits, hits := 0, 0, 0
	defer func() {
		t.Logf("streq gateway: fixtures=18 modes=2 HTTP requests=%d expected_hits=%d actual_403=%d", requests, expectedHits, hits)
	}()
	for _, fixture := range []struct {
		name, operator, input, target, transform string
		match                                    bool
	}{
		{"exact", "streq", "token-41", "token-41", "", true},
		{"leading_zero", "streq", "000041", "41", "", false},
		{"decimal", "streq", "41.0", "41", "", false},
		{"exponent", "streq", "4.1e1", "41", "", false},
		{"plus_sign", "streq", "+41", "41", "", false},
		{"whitespace", "streq", " 41 ", "41", "", false},
		{"float64_adjacent_integer", "streq", "9007199254740993", "9007199254740992", "", false},
		{"infinity_spelling", "streq", "+Inf", "Inf", "", false},
		{"case_sensitive", "streq", "Token", "token", "", false},
		{"unicode_not_normalized", "streq", "e\u0301", "é", "", false},
		{"nul_exact", "streq", "410042", "A\x00B", ",t:hexDecode", true},
		{"nul_not_terminator", "streq", "410042", "A", ",t:hexDecode", false},
		{"high_byte_not_discarded", "streq", "41ff42", "AB", ",t:hexDecode", false},
		{"runtime_method_target", "streq", "GET", "%{REQUEST_METHOD}", "", true},
		{"missing_macro_empty", "streq", "", "%{tx.missing}", "", true},
		{"missing_macro_literal_collision", "streq", "%{TX:missing}", "%{TX:missing}", "", false},
		{"eq_numeric_control", "eq", "000041", "41", "", true},
		{"eq_int32_overflow_control", "eq", "9007199254740993", "9007199254740992", "", true},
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
				body := fmt.Sprintf(`SecRule ARGS:token "@%s %s" "id:918150,phase:2,t:none%s,deny,status:403,log,msg:'streq operator gateway fixture',severity:'CRITICAL'"`, fixture.operator, fixture.target, fixture.transform)
				engine := rules.New(rules.Options{})
				engine.Load(map[string]string{"streq-operator.conf": body})
				if errs := engine.Stats().Errors; len(errs) != 0 {
					t.Fatal(errs)
				}
				var policy *fusion.Policy
				if fused {
					p := fusion.DefaultPolicy()
					p.EnableSemantic, p.AutoBanTTLSec = false, 0
					policy = &p
				}
				rt := New(&config.Config{Mode: "block", Sites: []config.Site{{ID: "streq-operator", Domains: []string{"*"}, Upstream: origin.URL, Fusion: policy}}}, engine, logger)
				t.Cleanup(rt.Close)
				gateway := httptest.NewServer(rt)
				t.Cleanup(gateway.Close)
				client := gateway.Client()
				client.Timeout = 5 * time.Second
				wantEvents := make(map[string]bool)
				for _, form := range []bool{false, true} {
					candidate := fixture.input
					if form && fixture.name == "runtime_method_target" {
						candidate = "POST"
					}
					prefix, suffix := "not-", "-not"
					if fixture.transform != "" {
						prefix, suffix = "6666", "6666"
					}
					beforeValue, afterValue := prefix+candidate, candidate+suffix
					if fixture.operator == "eq" {
						// Suffix text is a valid integer-prefix match; use unequal integers.
						beforeValue, afterValue = "1", "2"
					}
					for i, tc := range []struct {
						name, value string
						block       bool
					}{
						{"near_miss", beforeValue, false}, {"candidate", candidate, fixture.match}, {"after_hit_near_miss", afterValue, false},
					} {
						// The other argument always contains the candidate: ARGS:token isolates it.
						token := "token=" + url.QueryEscape(tc.value) + "&other=" + url.QueryEscape(candidate)
						uri := fmt.Sprintf("/streq-operator//wire/%%2e/%t/%d?keep=%%2f+%%20", form, i)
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
						if event.RuleID != "918150" || event.ScoreOnly || event.Findings != 1 || event.Status != 403 || (event.Action != "deny" && event.Action != "block") {
							t.Errorf("streq match lost single deny identity: %+v", event)
						}
					} else if event.RuleID != "" || event.Findings != 0 || event.Score != 0 || event.Status != 200 || event.Action != "pass" {
						t.Errorf("nonmatching streq gained detection effects: %+v", event)
					}
				}
				if len(wantEvents) != 0 {
					t.Errorf("missing request audits: %v", wantEvents)
				}
				if bans := rt.Fusion().Bans(); len(bans) != 0 {
					t.Errorf("streq fixture created IP bans: %+v", bans)
				}
			})
		}
	}
}
