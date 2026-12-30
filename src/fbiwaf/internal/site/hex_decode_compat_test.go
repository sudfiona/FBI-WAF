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

func TestHexDecodeCompatGateway(t *testing.T) {
	// Pinned ModSecurity 98f35453fc7e555bf7e2a1ed663e4b908bbada55:
	// https://raw.githubusercontent.com/owasp-modsecurity/ModSecurity/98f35453fc7e555bf7e2a1ed663e4b908bbada55/src/utils/string.h
	// xsingle2c(b) is b >= 'A' ? ((b & 0xdf) - 'A') + 10 : b - '0'.
	// x2c uses unsigned-byte *16 + second, wrapping modulo 256.
	// Literal expected bytes include malformed pairs; no VALID_HEX gate applies.
	// sqlHexDecode and the historical sqllhexdecode retain their separate semantics.
	requests, expectedHits, hits := 0, 0, 0
	defer func() {
		t.Logf("hexDecode compatibility gateway: fixtures=23 modes=2 HTTP requests=%d expected_hits=%d actual_403=%d", requests, expectedHits, hits)
	}()
	for _, fixture := range []struct {
		name, transform, input, target string
		match                          bool
	}{
		{"valid_mixed_case", "hexDecode,t:hexEncode", "414a4F", "414a4f", true},
		{"valid_binary_output", "hexDecode,t:hexEncode", "00017f80ff", "00017f80ff", true},
		{"invalid_first_digit", "hexDecode,t:hexEncode", "g1", "01", true},
		{"invalid_second_digit", "hexDecode,t:hexEncode", "1g", "20", true},
		{"invalid_both_digits", "hexDecode,t:hexEncode", "gg", "10", true},
		{"invalid_pair_not_preserved", "hexDecode,t:hexEncode", "gg", "6767", false},
		{"plus_first_byte", "hexDecode,t:hexEncode", "+1", "b1", true},
		{"plus_second_byte", "hexDecode,t:hexEncode", "1+", "0b", true},
		{"punctuation_below_A", "hexDecode,t:hexEncode", "/:", "fa", true},
		{"punctuation_branch_boundary", "hexDecode,t:hexEncode", "@`", "09", true},
		{"all_ascii_whitespace", "hexDecode,t:hexEncode", " \t\n\r\v\f", "d97d8c", true},
		{"raw_nul_high_bytes", "hexDecode,t:hexEncode", "\x001\xff1\x80\xff", "018138", true},
		{"utf8_as_raw_pair", "hexDecode,t:hexEncode", "é", "12", true},
		{"odd_nibble_discarded", "hexDecode,t:hexEncode", "414", "41", true},
		{"odd_invalid_tail_discarded", "hexDecode,t:hexEncode", "g1Z", "01", true},
		{"single_nibble_not_preserved", "hexDecode,t:hexEncode", "4", "34", false},
		{"single_pass_literal", "hexDecode,t:hexEncode", "3431", "3431", true},
		{"single_pass_not_recursive", "hexDecode,t:hexEncode", "3431", "41", false},
		{"explicit_second_transform", "hexDecode,t:hexDecode,t:hexEncode", "3431", "41", true},
		{"sql_local_malformed_unchanged", "sqlHexDecode,t:hexEncode", "0x41zz0X42!0x4g", "417a7a422130783467", true},
		{"sql_bare_hex_unchanged", "sqlHexDecode,t:hexEncode", "4142", "34313432", true},
		{"legacy_invalid_and_plus_preserved", "sqllhexdecode,t:hexEncode", "g1+1", "67312b31", true},
		{"legacy_odd_tail_discarded", "sqllhexdecode,t:hexEncode", "414", "41", true},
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
				body := fmt.Sprintf(`SecRule ARGS:token "@streq %s" "id:918140,phase:2,t:none,t:%s,deny,status:403,log,msg:'hexDecode compatibility transform gateway fixture',severity:'CRITICAL'"`, fixture.target, fixture.transform)
				engine := rules.New(rules.Options{})
				engine.Load(map[string]string{"hex-decode-compat.conf": body})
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
				rt := New(&config.Config{Mode: "block", Sites: []config.Site{{ID: "hex-decode-compat", Domains: []string{"*"}, Upstream: origin.URL, Fusion: policy}}}, engine, logger)
				t.Cleanup(rt.Close)
				gateway := httptest.NewServer(rt)
				t.Cleanup(gateway.Close)
				client := gateway.Client()
				client.Timeout = 5 * time.Second
				wantEvents := make(map[string]bool)
				var wantOriginCalls int32
				for _, form := range []bool{false, true} {
					// Control and binary bytes use forms to avoid the independent URI guard.
					if !form && strings.ContainsAny(fixture.input, "\x00\x01\xff\r\n\t\v\f") {
						continue
					}
					// Eight added bytes survive either one or two decodes, including odd tails.
					// Nondecimal output also avoids streq's legacy numeric-equivalence fallback.
					for i, tc := range []struct {
						name, value string
						block       bool
					}{{"near_miss", "66666666" + fixture.input, false}, {"transformed", fixture.input, fixture.match}, {"after_hit_near_miss", fixture.input + "66666666", false}} {
						// The other argument contains the exact candidate on every request;
						// only ARGS:token may contribute to the exact streq rule.
						token := "token=" + url.QueryEscape(tc.value) + "&other=" + url.QueryEscape(fixture.input)
						uri := fmt.Sprintf("/hex-decode-compat//wire/%%2e/%t/%d?keep=%%2f+%%20", form, i)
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
						if event.RuleID != "918140" || event.ScoreOnly || event.Findings != 1 || event.Status != 403 || (event.Action != "deny" && event.Action != "block") {
							t.Errorf("hexDecode compatibility match lost deny rule identity: %+v", event)
						}
					} else if event.RuleID != "" || event.Findings != 0 || event.Score != 0 || event.Status != 200 || event.Action != "pass" {
						t.Errorf("nonmatching hexDecode compatibility gained detection effects: %+v", event)
					}
				}
				if len(wantEvents) != 0 {
					t.Errorf("missing request audits: %v", wantEvents)
				}
				if bans := rt.Fusion().Bans(); len(bans) != 0 {
					t.Errorf("hexDecode compatibility transform fixture created IP bans: %+v", bans)
				}
			})
		}
	}
}
