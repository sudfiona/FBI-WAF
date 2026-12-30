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

func TestEqOperatorGateway(t *testing.T) {
	// ModSecurity eq uses std::stoi decimal prefixes, int32 range, and zero on failure.
	// Non-eq controls preserve streq and the subsequent signed64 gt migration.
	requests, expectedHits, hits := 0, 0, 0
	defer func() {
		t.Logf("eq gateway: fixtures=24 modes=2 HTTP requests=%d expected_hits=%d actual_403=%d", requests, expectedHits, hits)
	}()
	for _, fixture := range []struct {
		name, operator, input, target, transform string
		match                                    bool
	}{
		{"exact_integer", "eq", "000041", "41", "", true},
		{"distinct_integers", "eq", "41", "42", "", false},
		{"signed_zero", "eq", "+0", "-0", "", true},
		{"ascii_whitespace_signed_prefix", "eq", "090a0b0c0d202d3030303431737566666978", "-41", ",t:hexDecode", true},
		{"decimal_truncates", "eq", "41.99", "41", "", true},
		{"exponent_decimal_prefix", "eq", "4.1e1", "4", "", true},
		{"numeric_suffix", "eq", "41tail", "41", "", true},
		{"invalid_zero", "eq", "word", "0", "", true},
		{"empty_zero", "eq", "", "0", "", true},
		{"infinity_zero", "eq", "+Inf", "0", "", true},
		{"nan_zero", "eq", "NaN", "0", "", true},
		{"positive_int32_overflow_zero", "eq", "2147483648", "0", "", true},
		{"negative_int32_overflow_zero", "eq", "-2147483649", "0", "", true},
		{"huge_integer_zero", "eq", "999999999999999999999999999999999999999999999999", "0", "", true},
		{"non_ascii_whitespace_zero", "eq", "\u00a041", "0", "", true},
		{"nul_terminates_prefix", "eq", "3431006a756e6b", "41", ",t:hexDecode", true},
		{"runtime_method_nonnumeric_zero", "eq", "0", "%{REQUEST_METHOD}", "", true},
		{"missing_macro_numeric_prefix", "eq", "41", "%{tx.missing}41", "", true},
		{"missing_macro_zero", "eq", "0", "%{tx.missing}", "", true},
		{"hex_spelling_decimal_zero", "eq", "0x29", "0", "", true},
		{"int32_max_exact", "eq", "2147483647", "2147483647", "", true},
		{"int32_min_exact", "eq", "-2147483648", "-2147483648", "", true},
		{"streq_exact_control", "streq", "41", "041", "", false},
		{"gt_integer_prefix_control", "gt", "41.9", "41.5", "", false},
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
				body := fmt.Sprintf(`SecRule ARGS:token "@%s %s" "id:918160,phase:2,t:none%s,deny,status:403,log,msg:'eq operator gateway fixture',severity:'CRITICAL'"`, fixture.operator, fixture.target, fixture.transform)
				engine := rules.New(rules.Options{})
				engine.Load(map[string]string{"eq-operator.conf": body})
				if errs := engine.Stats().Errors; len(errs) != 0 {
					t.Fatal(errs)
				}
				var policy *fusion.Policy
				if fused {
					p := fusion.DefaultPolicy()
					p.EnableSemantic, p.AutoBanTTLSec = false, 0
					policy = &p
				}
				rt := New(&config.Config{Mode: "block", Sites: []config.Site{{ID: "eq-operator", Domains: []string{"*"}, Upstream: origin.URL, Fusion: policy}}}, engine, logger)
				t.Cleanup(rt.Close)
				gateway := httptest.NewServer(rt)
				t.Cleanup(gateway.Close)
				client := gateway.Client()
				client.Timeout = 5 * time.Second
				wantEvents := make(map[string]bool)
				for _, form := range []bool{false, true} {
					candidate := fixture.input
					// Invalid eq operands become zero, so use explicit unequal integer negatives.
					beforeMiss, afterMiss := "1", "2"
					if fixture.transform != "" {
						beforeMiss, afterMiss = "31", "32" // ASCII hex for 1 and 2.
					}
					for i, tc := range []struct {
						name, value string
						block       bool
					}{
						{"near_miss", beforeMiss, false}, {"candidate", candidate, fixture.match}, {"after_hit_near_miss", afterMiss, false},
					} {
						// The other argument always contains the candidate: ARGS:token isolates it.
						token := "token=" + url.QueryEscape(tc.value) + "&other=" + url.QueryEscape(candidate)
						uri := fmt.Sprintf("/eq-operator//wire/%%2e/%t/%d?keep=%%2f+%%20", form, i)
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
						if event.RuleID != "918160" || event.ScoreOnly || event.Findings != 1 || event.Status != 403 || (event.Action != "deny" && event.Action != "block") {
							t.Errorf("eq match lost single deny identity: %+v", event)
						}
					} else if event.RuleID != "" || event.Findings != 0 || event.Score != 0 || event.Status != 200 || event.Action != "pass" {
						t.Errorf("nonmatching eq gained detection effects: %+v", event)
					}
				}
				if len(wantEvents) != 0 {
					t.Errorf("missing request audits: %v", wantEvents)
				}
				if bans := rt.Fusion().Bans(); len(bans) != 0 {
					t.Errorf("eq fixture created IP bans: %+v", bans)
				}
			})
		}
	}
}
