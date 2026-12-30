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

func TestCSSTransformGateway(t *testing.T) {
	// Pinned ModSecurity 98f35453fc7e555bf7e2a1ed663e4b908bbada55:
	// https://raw.githubusercontent.com/owasp-modsecurity/ModSecurity/98f35453fc7e555bf7e2a1ed663e4b908bbada55/src/actions/transformations/css_decode.cc
	// Literal byte expectations cover 1..6 hex digits, restricted fullwidth
	// mapping, one ASCII whitespace, LF continuation, and nonrecursive decoding.
	requests, expectedHits, hits := 0, 0, 0
	defer func() {
		t.Logf("CSS gateway: fixtures=22 modes=2 HTTP requests=%d expected_hits=%d actual_403=%d", requests, expectedHits, hits)
	}()
	for _, fixture := range []struct {
		name, transform, input, target string
		match                          bool
	}{
		{"hex_widths_low_byte", "cssDecode,t:hexEncode", `\4\41\141\0141\00141\000141`, "044141414141", true},
		{"practical_identifier", "cssDecode,t:hexEncode", `\70rivate`, "70726976617465", true},
		{"fullwidth_allowed_widths", "cssDecode,t:hexEncode", `\ff1c\0FF1C\00Ff1c`, "3c3c3c", true},
		{"fullwidth_nonzero_prefix_excluded", "cssDecode,t:hexEncode", `\1ff1c\10ff1c`, "1c1c", true},
		{"fullwidth_range_edges", "cssDecode,t:hexEncode", `\ff00\ff01\ff5e\ff5f`, "00217e5f", true},
		{"seven_digit_boundary", "cssDecode,t:hexEncode", `\0000412`, "4132", true},
		{"six_digit_low_byte", "cssDecode,t:hexEncode", `\1234567`, "5637", true},
		{"all_six_ascii_whitespace_terminators", "cssDecode,t:hexEncode", "\\41 \\42\t\\43\n\\44\v\\45\f\\46\r", "414243444546", true},
		{"only_one_whitespace_consumed", "cssDecode,t:hexEncode", `\41  Z`, "41205a", true},
		{"non_ascii_whitespace_opaque", "cssDecode,t:hexEncode", "\\41 Z", "41c2a05a", true},
		{"backslash_lf_removed", "cssDecode,t:hexEncode", "a\\\nb", "6162", true},
		{"backslash_crlf_keeps_crlf", "cssDecode,t:hexEncode", "a\\\r\nb", "610d0a62", true},
		{"nonhex_punctuation_single_byte", "cssDecode,t:hexEncode", `\q\z\/\'\"\?`, "717a2f27223f", true},
		{"trailing_backslash_removed", "cssDecode,t:hexEncode", `end\`, "656e64", true},
		{"single_pass_literal", "cssDecode,t:hexEncode", `\\41`, "5c3431", true},
		{"single_pass_not_recursive", "cssDecode,t:hexEncode", `\\41`, "41", false},
		{"explicit_second_transform", "cssDecode,t:cssDecode,t:hexEncode", `\\41`, "41", true},
		{"binary_nul_high_bytes", "cssDecode,t:hexEncode", "\xff\\00\x00\\e9", "ff0000e9", true},
		{"utf8_bytes_opaque", "cssDecode,t:hexEncode", "中\\41é😀", "e4b8ad41c3a9f09f9880", true},
		{"css_differs_from_js_and_ansi", "cssDecode,t:hexEncode", `\x41\u0041\101\n`, "7834317530303431016e", true},
		{"js_fullwidth_behavior_retained", "jsDecode,t:hexEncode", `\uFF50rivate`, "70726976617465", true},
		{"ansi_octal_upperhex_behavior_retained", "escapeSeqDecode,t:hexEncode", `\777\X41`, "ff41", true},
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
				body := fmt.Sprintf(`SecRule ARGS:token "@streq %s" "id:918130,phase:2,t:none,t:%s,deny,status:403,log,msg:'CSS transform gateway fixture',severity:'CRITICAL'"`, fixture.target, fixture.transform)
				engine := rules.New(rules.Options{})
				engine.Load(map[string]string{"css-transform.conf": body})
				if errs := engine.Stats().Errors; len(errs) != 0 {
					t.Fatal(errs)
				}
				var policy *fusion.Policy
				if fused {
					p := fusion.DefaultPolicy()
					p.EnableSemantic = false
					p.AutoBanTTLSec = 0
					policy = &p
				}
				rt := New(&config.Config{Mode: "block", Sites: []config.Site{{ID: "css-transform", Domains: []string{"*"}, Upstream: origin.URL, Fusion: policy}}}, engine, logger)
				t.Cleanup(rt.Close)
				gateway := httptest.NewServer(rt)
				t.Cleanup(gateway.Close)
				client := gateway.Client()
				client.Timeout = 5 * time.Second
				wantEvents := make(map[string]bool)
				var wantOriginCalls int32
				for _, form := range []bool{false, true} {
					// Binary bytes and CR/LF use forms to avoid the independent URI guard.
					if !form && strings.ContainsAny(fixture.input, "\x00\xff\r\n") {
						continue
					}
					for i, tc := range []struct {
						name, value string
						block       bool
					}{{"near_miss", "near:" + fixture.input, false}, {"transformed", fixture.input, fixture.match}, {"after_hit_near_miss", fixture.input + "!", false}} {
						// The other argument contains the exact candidate on every request;
						// only ARGS:token may contribute to the exact streq rule.
						token := "token=" + url.QueryEscape(tc.value) + "&other=" + url.QueryEscape(fixture.input)
						uri := fmt.Sprintf("/css-transform//wire/%%2e/%t/%d?keep=%%2f+%%20", form, i)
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
						} else {
							wantOriginCalls++
						}
						if readErr != nil || resp.StatusCode != wantStatus || calls.Load() != wantCalls {
							t.Errorf("form=%t %s value=%q: status=%d want=%d origin_calls=%d want=%d read_error=%v", form, tc.name, tc.value, resp.StatusCode, wantStatus, calls.Load(), wantCalls, readErr)
						}
						if !tc.block && resp.StatusCode == http.StatusOK && string(got) != "HTTP/1.1\n"+uri+"\n"+wireBody {
							t.Errorf("form=%t %s: forwarded request=%q want unchanged %q", form, tc.name, got, "HTTP/1.1\n"+uri+"\n"+wireBody)
						}
					}
				}
				if calls.Load() != wantOriginCalls {
					t.Errorf("total origin calls=%d want=%d", calls.Load(), wantOriginCalls)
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
						if event.RuleID != "918130" || event.ScoreOnly || event.Findings != 1 || event.Status != 403 || (event.Action != "deny" && event.Action != "block") {
							t.Errorf("CSS match lost deny rule identity: %+v", event)
						}
					} else if event.RuleID != "" || event.Findings != 0 || event.Score != 0 || event.Status != 200 || event.Action != "pass" {
						t.Errorf("nonmatching CSS gained detection effects: %+v", event)
					}
				}
				if len(wantEvents) != 0 {
					t.Errorf("missing request audits: %v", wantEvents)
				}
				if bans := rt.Fusion().Bans(); len(bans) != 0 {
					t.Errorf("CSS transform fixture created IP bans: %+v", bans)
				}
			})
		}
	}
}
