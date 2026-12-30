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

func TestPMOperatorGateway(t *testing.T) {
	// ModSecurity 98f35453fc7e555bf7e2a1ed663e4b908bbada55 pm.cc/acmp.cc: ASCII-insensitive literal substrings; parse_pm_content decodes before ASCII6 tokenization.
	// Hard fixtures cover literals, parameter decoding, macro non-expansion, and binary inputs; each has independent before/after misses.
	requests, expectedHits, hits := 0, 0, 0
	defer func() {
		t.Logf("pm gateway: fixtures=28 modes=2 HTTP requests=%d expected_hits=%d actual_403=%d", requests, expectedHits, hits)
	}()
	for _, fixture := range []struct {
		name, operator, input, target, transform string
		match                                    bool
	}{
		{"middle_substring", "pm", "prefixTOKENsuffix", "TOKEN", "", true},
		{"ascii_case_fold", "pm", "preToKeNpost", "token", "", true},
		{"punctuation_no_word_boundary", "pm", "pre://post", "://", "", true},
		{"star_is_literal", "pm", "prea*bpost", "a*b", "", true},
		{"star_not_wildcard", "pm", "ab", "a*b", "", false},
		{"question_is_literal", "pm", "prea?bpost", "a?b", "", true},
		{"question_not_wildcard", "pm", "acb", "a?b", "", false},
		{"leading_bang_is_literal", "pm", "pre!tokenpost", "!token", "", true},
		{"empty_list", "pm", "token", "", "", false},
		{"ascii_whitespace_only_list", "pm", "token", "|20090a0b0c0d|", "", false},
		{"ascii_six_separators", "pm", "preBETAsuffix", "alpha|20090a0b0c0d|beta", "", true},
		{"nbsp_not_separator", "pm", "beta", "alpha\u00a0beta", "", false},
		{"utf8_literal", "pm", "世界您好", "界您", "", true},
		{"unicode_case_not_folded", "pm", "ä", "Ä", "", false},
		{"runtime_macro_is_literal", "pm", "pre%{REQUEST_METHOD}post", "%{REQUEST_METHOD}", "", true},
		{"runtime_macro_not_expanded", "pm", "GET", "%{REQUEST_METHOD}", "", false},
		{"hex_ascii_phrase", "pm", "preTOKENpost", "|544f4b454e|", "", true},
		{"odd_hex_tail_ignored", "pm", "preZpost", "|5a4|", "", true},
		{"invalid_hex_falls_back_literal", "pm", "pre|zz|post", "|zz|", "", true},
		{"unsupported_escape_falls_back_literal", "pm", `prea\qbpost`, `a\qb`, "", true},
		{"escaped_colon_semicolon", "pm", "prea:b;cpost", `a\:b\;c`, "", true},
		{"escaped_backslash", "pm", `prea\bpost`, `a\\b`, "", true},
		{"nul_literal", "pm", "410042", "|00|", ",t:hexDecode", true},
		{"nul_not_discarded", "pm", "410042", "AB", ",t:hexDecode", false},
		{"high_byte_literal", "pm", "41ff42", "|ff|", ",t:hexDecode", true},
		{"escaped_quote", "pm", `prea"bpost`, `a\"b`, "", true},
		{"contains_case_control", "contains", "preTOKENpost", "token", "", false},
		{"streq_exact_control", "streq", "TOKEN", "TOKEN", "", true},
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
				body := fmt.Sprintf(`SecRule ARGS:token "@%s %s" "id:918220,phase:2,t:none%s,deny,status:403,log,msg:'pm operator gateway fixture',severity:'CRITICAL'"`, fixture.operator, fixture.target, fixture.transform)
				engine := rules.New(rules.Options{})
				engine.Load(map[string]string{"pm-operator.conf": body})
				if errs := engine.Stats().Errors; len(errs) != 0 {
					t.Fatal(errs)
				}
				var policy *fusion.Policy
				if fused {
					p := fusion.DefaultPolicy()
					p.EnableSemantic, p.AutoBanTTLSec = false, 0
					policy = &p
				}
				rt := New(&config.Config{Mode: "block", Sites: []config.Site{{ID: "pm-operator", Domains: []string{"*"}, Upstream: origin.URL, Fusion: policy}}}, engine, logger)
				t.Cleanup(rt.Close)
				gateway := httptest.NewServer(rt)
				t.Cleanup(gateway.Close)
				client := gateway.Client()
				client.Timeout = 5 * time.Second
				wantEvents := make(map[string]bool)
				for _, form := range []bool{false, true} {
					candidate := fixture.input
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
						uri := fmt.Sprintf("/pm-operator//wire/%%2e/%t/%d?keep=%%2f+%%20", form, i)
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
						if event.RuleID != "918220" || event.ScoreOnly || event.Findings != 1 || event.Status != 403 || (event.Action != "deny" && event.Action != "block") {
							t.Errorf("pm match lost single deny identity: %+v", event)
						}
					} else if event.RuleID != "" || event.Findings != 0 || event.Score != 0 || event.Status != 200 || event.Action != "pass" {
						t.Errorf("nonmatching pm gained detection effects: %+v", event)
					}
				}
				if len(wantEvents) != 0 {
					t.Errorf("missing request audits: %v", wantEvents)
				}
				if bans := rt.Fusion().Bans(); len(bans) != 0 {
					t.Errorf("pm fixture created IP bans: %+v", bans)
				}
			})
		}
	}
}
