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

func TestHTMLEntityTransformGateway(t *testing.T) {
	// Pinned ModSecurity 98f35453fc7e555bf7e2a1ed663e4b908bbada55:
	// src/actions/transformations/html_entity_decode.cc. The first fixture
	// contains all 44 named entities in source order, with literal byte output.
	// Numeric overflow follows Linux signed-64 strtol saturation before byte cast.
	requests := 0
	defer func() { t.Logf("HTML entity gateway: fixtures=20 modes=2 HTTP requests=%d", requests) }()
	for _, fixture := range []struct {
		name, transform, input, target string
		match                          bool
	}{
		{"all_44_named_entities", "htmlEntityDecode,t:hexEncode", "&amp;&apos;&ast;&bsol;&colon;&comma;&commat;&diacriticalgrave;&dollar;&equals;&excl;&grave;&gt;&hat;&lbrace;&lbrack;&lcub;&lowbar;&lpar;&lsqb;&lt;&midast;&nbsp;&newline;&nonbreakingspace;&num;&percnt;&period;&plus;&quest;&quot;&rbrace;&rbrack;&rcub;&rpar;&rsqb;&semi;&shy;&sol;&tab;&underbar;&verbar;&vert;&verticalline;", "26272a5c3a2c4060243d21603e5e7b5b7b5f285b3c2aa00aa023252e2b3f227d5d7d295d3bad2f095f7c7c7c", true},
		{"named_case_optional_semicolon", "htmlEntityDecode,t:hexEncode", "&aMp&LT!&CoLoN", "263c213a", true},
		{"unknown_full_tokens_preserved", "htmlEntityDecode", "&ltest;&ampx;&lt1;&caret;&hyphen;&tilde;&copy;", "&ltest;&ampx;&lt1;&caret;&hyphen;&tilde;&copy;", true},
		{"unknown_prefix_not_decoded", "htmlEntityDecode", "&ltest;", "<est;", false},
		{"decimal_optional_semicolon", "htmlEntityDecode", "&#00065/&#66;", "A/B", true},
		{"hex_xX_optional_semicolon", "htmlEntityDecode", "&#x41/&#X000042z", "A/Bz", true},
		{"complete_numeric_digit_run", "htmlEntityDecode,t:hexEncode", "&#6561;&#x4142;", "a142", true},
		{"numeric_low_bytes_without_html5_repair", "htmlEntityDecode,t:hexEncode", "&#0;&#128;&#xD800;&#1114112;&#x1F600;", "0080000000", true},
		{"signed64_overflow_saturates", "htmlEntityDecode,t:hexEncode", "&#9223372036854775807;&#9223372036854775808;&#18446744073709551616;&#x8000000000000000;", "ffffffff", true},
		{"malformed_entities_preserved", "htmlEntityDecode", "&#;&#x;&#Xg;&#-1;&# 65;&", "&#;&#x;&#Xg;&#-1;&# 65;&", true},
		{"single_pass_literal", "htmlEntityDecode", "&amp;lt;", "&lt;", true},
		{"single_pass_not_recursive", "htmlEntityDecode", "&amp;lt;", "<", false},
		{"explicit_second_transform", "htmlEntityDecode,t:htmlEntityDecode", "&amp;lt;", "<", true},
		{"named_nbsp_shy_raw_bytes", "htmlEntityDecode,t:hexEncode", "&nbsp;&shy;&NonBreakingSpace;", "a0ada0", true},
		{"spec_ascii_names", "htmlEntityDecode", "&lcub;&excl;&Hat;", "{!^", true},
		{"legacy_unicode_retained", "htmlDecode,t:hexEncode", "&#x1F600;", "f09f9880", true},
		{"legacy_nbsp_shy_utf8_retained", "htmlDecode,t:hexEncode", "&nbsp;&shy;", "c2a0c2ad", true},
		{"legacy_html5_repairs_retained", "htmlDecode,t:hexEncode", "&#0;&#128;&copy;", "efbfbde282acc2a9", true},
		{"standard_html5_differences", "htmlEntityDecode,t:hexEncode", "&#0;&#128;&copy;", "008026636f70793b", true},
		{"raw_binary_around_entity", "htmlEntityDecode,t:hexEncode", "\xff&LT;\x00", "ff3c00", true},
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
				body := fmt.Sprintf(`SecRule ARGS:token "@streq %s" "id:918120,phase:2,t:none,t:%s,deny,status:403,log,msg:'HTML entity transform gateway fixture',severity:'CRITICAL'"`, fixture.target, fixture.transform)
				engine := rules.New(rules.Options{})
				engine.Load(map[string]string{"html-entity-transform.conf": body})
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
				rt := New(&config.Config{Mode: "block", Sites: []config.Site{{ID: "html-entity-transform", Domains: []string{"*"}, Upstream: origin.URL, Fusion: policy}}}, engine, logger)
				t.Cleanup(rt.Close)
				gateway := httptest.NewServer(rt)
				t.Cleanup(gateway.Close)
				client := gateway.Client()
				client.Timeout = 5 * time.Second
				wantEvents := make(map[string]bool)
				var wantOriginCalls int32
				for _, form := range []bool{false, true} {
					// Raw binary input uses forms to avoid the independent URI guard.
					if !form && strings.ContainsAny(fixture.input, "\x00\xff") {
						continue
					}
					for i, tc := range []struct {
						name, value string
						block       bool
					}{{"near_miss", "near:" + fixture.input, false}, {"transformed", fixture.input, fixture.match}, {"after_hit_near_miss", fixture.input + "!", false}} {
						// The other argument contains the exact candidate on every request;
						// only ARGS:token may contribute to the exact streq rule.
						token := "token=" + url.QueryEscape(tc.value) + "&other=" + url.QueryEscape(fixture.input)
						uri := fmt.Sprintf("/html-entity-transform//wire/%%2e/%t/%d?keep=%%2f+%%20", form, i)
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
						resp, err := client.Do(req)
						if err != nil {
							t.Fatal(err)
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
						if event.RuleID != "918120" || event.ScoreOnly || event.Findings != 1 || event.Status != 403 || (event.Action != "deny" && event.Action != "block") {
							t.Errorf("HTML entity match lost deny rule identity: %+v", event)
						}
					} else if event.RuleID != "" || event.Findings != 0 || event.Score != 0 || event.Status != 200 || event.Action != "pass" {
						t.Errorf("nonmatching HTML entity gained detection effects: %+v", event)
					}
				}
				if len(wantEvents) != 0 {
					t.Errorf("missing request audits: %v", wantEvents)
				}
				if bans := rt.Fusion().Bans(); len(bans) != 0 {
					t.Errorf("HTML entity transform fixture created IP bans: %+v", bans)
				}
			})
		}
	}
}
