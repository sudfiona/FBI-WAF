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

func TestWithinOperatorGateway(t *testing.T) {
	// ModSecurity 98f35453fc7e555bf7e2a1ed663e4b908bbada55 within.cc uses exact byte substrings after target expansion.
	// Every candidate has explicit nonmatching values before and after it; no trimming or case folding applies.
	requests, expectedHits, hits := 0, 0, 0
	defer func() {
		t.Logf("within gateway: fixtures=26 modes=2 HTTP requests=%d expected_hits=%d actual_403=%d", requests, expectedHits, hits)
	}()
	for _, fixture := range []struct {
		name, operator, input, target, transform string
		match                                    bool
	}{
		{"full_target", "within", "TRACE CONNECT", "TRACE CONNECT", "", true},
		{"internal_substring", "within", "RAC", "TRACE CONNECT", "", true},
		{"cross_space_substring", "within", "E CON", "TRACE CONNECT", "", true},
		{"case_sensitive_false", "within", "trace", "TRACE CONNECT", "", false},
		{"leading_input_space_not_trimmed", "within", " TRACE", "TRACE", "", false},
		{"trailing_input_space_not_trimmed", "within", "TRACE ", "TRACE", "", false},
		{"target_spaces_preserved", "within", " TRACE ", "%{tx.missing} TRACE %{tx.missing}", "", true},
		{"empty_input_nonempty_target", "within", "", "TRACE CONNECT", "", true},
		{"empty_input_empty_target", "within", "", "", "", true},
		{"nonempty_input_empty_target", "within", "TRACE", "", "", false},
		{"unicode_substring", "within", "界您", "世界您好", "", true},
		{"unicode_not_normalized", "within", "e\u0301", "café", "", false},
		{"nbsp_substring", "within", "\u00a0", "A\u00a0B", "", true},
		{"nbsp_not_ascii_space", "within", " ", "A\u00a0B", "", false},
		{"nul_substring", "within", "00", "A\x00B", ",t:hexDecode", true},
		{"nul_not_terminator", "within", "410042", "A", ",t:hexDecode", false},
		{"high_byte_substring", "within", "ff", "A\xffB", ",t:hexDecode", true},
		{"high_byte_not_discarded", "within", "41ff42", "AB", ",t:hexDecode", false},
		{"runtime_method_substring", "within", "ET", "%{REQUEST_METHOD}", "", true},
		{"runtime_macro_literal_false_positive", "within", "%{REQUEST_METHOD}", "%{REQUEST_METHOD}", "", false},
		{"missing_macro_empty_target", "within", "", "%{tx.missing}", "", true},
		{"missing_macro_literal_false_positive", "within", "%{TX:missing}", "%{TX:missing}", "", false},
		{"contains_explicit_lowercase_control", "contains", "prefixTOKENsuffix", "token", ",t:lowercase", true},
		{"contains_direction_control", "contains", "TOK", "prefixTOKsuffix", "", false},
		{"streq_substring_control", "streq", "RAC", "TRACE", "", false},
		{"streq_exact_control", "streq", "TRACE", "TRACE", "", true},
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
				body := fmt.Sprintf(`SecRule ARGS:token "@%s %s" "id:918180,phase:2,t:none%s,deny,status:403,log,msg:'within operator gateway fixture',severity:'CRITICAL'"`, fixture.operator, fixture.target, fixture.transform)
				engine := rules.New(rules.Options{})
				engine.Load(map[string]string{"within-operator.conf": body})
				if errs := engine.Stats().Errors; len(errs) != 0 {
					t.Fatal(errs)
				}
				var policy *fusion.Policy
				if fused {
					p := fusion.DefaultPolicy()
					p.EnableSemantic, p.AutoBanTTLSec = false, 0
					policy = &p
				}
				rt := New(&config.Config{Mode: "block", Sites: []config.Site{{ID: "within-operator", Domains: []string{"*"}, Upstream: origin.URL, Fusion: policy}}}, engine, logger)
				t.Cleanup(rt.Close)
				gateway := httptest.NewServer(rt)
				t.Cleanup(gateway.Close)
				client := gateway.Client()
				client.Timeout = 5 * time.Second
				wantEvents := make(map[string]bool)
				for _, form := range []bool{false, true} {
					candidate := fixture.input
					if form && fixture.name == "runtime_method_substring" {
						candidate = "OS" // POST replaces GET in the expanded target.
					}
					beforeMiss, afterMiss := "~not~", "~after~"
					if strings.Contains(fixture.target, beforeMiss) || strings.Contains(fixture.target, afterMiss) {
						t.Fatal("negative fixture occurs in target")
					}
					if fixture.transform == ",t:hexDecode" {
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
						token := "token=" + url.QueryEscape(tc.value) + "&other=" + url.QueryEscape(candidate)
						uri := fmt.Sprintf("/within-operator//wire/%%2e/%t/%d?keep=%%2f+%%20", form, i)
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
						if event.RuleID != "918180" || event.ScoreOnly || event.Findings != 1 || event.Status != 403 || (event.Action != "deny" && event.Action != "block") {
							t.Errorf("within match lost single deny identity: %+v", event)
						}
					} else if event.RuleID != "" || event.Findings != 0 || event.Score != 0 || event.Status != 200 || event.Action != "pass" {
						t.Errorf("nonmatching within gained detection effects: %+v", event)
					}
				}
				if len(wantEvents) != 0 {
					t.Errorf("missing request audits: %v", wantEvents)
				}
				if bans := rt.Fusion().Bans(); len(bans) != 0 {
					t.Errorf("within fixture created IP bans: %+v", bans)
				}
			})
		}
	}
}
