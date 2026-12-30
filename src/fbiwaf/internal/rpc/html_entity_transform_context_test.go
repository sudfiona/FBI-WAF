package rpc

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	wafpb "fbiwaf/internal/pb"
	"google.golang.org/protobuf/proto"
)

func TestHTMLEntityTransformContextWire(t *testing.T) {
	// Pinned ModSecurity 98f35453fc7e555bf7e2a1ed663e4b908bbada55:
	// src/actions/transformations/html_entity_decode.cc. The first fixture
	// contains all 44 named entities in source order, with literal byte output.
	// Numeric overflow follows Linux signed-64 strtol saturation before byte cast.
	contexts, calls := 0, 0
	defer func() { t.Logf("HTML entity RPC: fixtures=20 contexts=%d mTLS calls=%d", contexts, calls) }()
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
		t.Run(fixture.name, func(t *testing.T) {
			rt, conn := eventWireClient(t, false)
			cfg := *rt.Config()
			cfg.Sites = append(cfg.Sites[:0:0], cfg.Sites...)
			p := rt.FusionPolicy("site-a")
			p.EnableSemantic = false
			p.AutoBanTTLSec = 0
			cfg.Sites[0].Fusion = &p
			if err := rt.ReloadChecked(&cfg); err != nil {
				t.Fatal(err)
			}
			body := fmt.Sprintf(`SecRule ARGS:token "@streq %s" "id:918120,phase:2,t:none,t:%s,deny,status:403,log,msg:'HTML entity transform wire fixture',severity:'CRITICAL'"`, fixture.target, fixture.transform)
			rt.Engine().Load(map[string]string{"html-entity-transform.conf": body})
			if errs := rt.Engine().Stats().Errors; len(errs) != 0 {
				t.Fatal(errs)
			}
			for _, form := range []bool{false, true} {
				// Raw binary input uses forms to avoid the independent URI guard.
				if !form && strings.ContainsAny(fixture.input, "\x00\xff") {
					continue
				}
				for i, tc := range []struct {
					name, value string
					block       bool
				}{{"near_miss", "near:" + fixture.input, false}, {"transformed", fixture.input, fixture.match}, {"after_hit_near_miss", fixture.input + "!", false}} {
					t.Run(fmt.Sprintf("form_%t/%s", form, tc.name), func(t *testing.T) {
						ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
						defer cancel()
						// Exact candidates in other arguments must never bypass ARGS:token.
						token := "token=" + url.QueryEscape(tc.value) + "&other=" + url.QueryEscape(fixture.input)
						h := &wafpb.HTTPContext{SiteId: "site-a", TraceId: fmt.Sprintf("html-entity-transform-%s-%t-%d", fixture.name, form, i), ClientIp: "192.0.2.99", Method: "GET", Uri: "/html-entity-transform//wire/%2e?keep=%2f+%20"}
						if form {
							h.Method = "POST"
							h.Headers = map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
							h.RawBody = []byte(token + "&keep=%2f+%20")
						} else {
							h.Uri += "&" + token
						}
						original := proto.Clone(h)
						contexts++
						calls++
						matched, err := wafpb.NewRuleEngineServiceClient(conn).MatchRules(ctx, h)
						if err != nil {
							t.Fatal(err)
						}
						calls++
						final, err := wafpb.NewWafSchedulerServiceClient(conn).DetectHTTP(ctx, h)
						if err != nil {
							t.Fatal(err)
						}
						wantCount, wantMatch, wantFinal := 0, wafpb.Verdict_VERDICT_ALLOW, wafpb.Verdict_VERDICT_ALLOW
						if tc.block {
							wantCount, wantMatch, wantFinal = 1, wafpb.Verdict_VERDICT_OBSERVE, wafpb.Verdict_VERDICT_BLOCK
						}
						if len(matched.Evidences) != wantCount || matched.Verdict != wantMatch {
							t.Errorf("value=%q MatchRules: evidences=%d want=%d verdict=%v want=%v", tc.value, len(matched.Evidences), wantCount, matched.Verdict, wantMatch)
						}
						if len(final.Evidences) != wantCount || final.Verdict != wantFinal {
							t.Errorf("value=%q DetectHTTP: evidences=%d want=%d verdict=%v want=%v", tc.value, len(final.Evidences), wantCount, final.Verdict, wantFinal)
						}
						for _, result := range []struct {
							name      string
							evidences []*wafpb.Evidence
						}{{"MatchRules", matched.Evidences}, {"DetectHTTP", final.Evidences}} {
							for _, evidence := range result.evidences {
								if evidence.Extra["rule_id"] != "918120" {
									t.Errorf("%s HTML entity match lost deny rule identity: %v", result.name, evidence)
								}
							}
						}
						if !proto.Equal(h, original) {
							t.Errorf("RPC calls mutated the original HTTP context: got=%v want=%v", h, original)
						}
						if bans := rt.Fusion().Bans(); len(bans) != 0 {
							t.Errorf("HTML entity transform fixture created IP bans: %+v", bans)
						}
					})
				}
			}
		})
	}
}
