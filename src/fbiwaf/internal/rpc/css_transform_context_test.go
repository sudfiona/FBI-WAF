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

func TestCSSTransformContextWire(t *testing.T) {
	// Pinned ModSecurity 98f35453fc7e555bf7e2a1ed663e4b908bbada55:
	// https://raw.githubusercontent.com/owasp-modsecurity/ModSecurity/98f35453fc7e555bf7e2a1ed663e4b908bbada55/src/actions/transformations/css_decode.cc
	// Literal byte expectations cover 1..6 hex digits, restricted fullwidth
	// mapping, one ASCII whitespace, LF continuation, and nonrecursive decoding.
	contexts, calls, expectedHits, matchEvidences, finalEvidences := 0, 0, 0, 0, 0
	defer func() {
		t.Logf("CSS RPC: fixtures=22 contexts=%d mTLS calls=%d expected_hits_per_service=%d MatchRules_evidences=%d DetectHTTP_evidences=%d", contexts, calls, expectedHits, matchEvidences, finalEvidences)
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
			body := fmt.Sprintf(`SecRule ARGS:token "@streq %s" "id:918130,phase:2,t:none,t:%s,deny,status:403,log,msg:'CSS transform wire fixture',severity:'CRITICAL'"`, fixture.target, fixture.transform)
			rt.Engine().Load(map[string]string{"css-transform.conf": body})
			if errs := rt.Engine().Stats().Errors; len(errs) != 0 {
				t.Fatal(errs)
			}
			for _, form := range []bool{false, true} {
				// Mirror gateway transport coverage; binary bytes and CR/LF use forms.
				if !form && strings.ContainsAny(fixture.input, "\x00\xff\r\n") {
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
						h := &wafpb.HTTPContext{SiteId: "site-a", TraceId: fmt.Sprintf("css-transform-%s-%t-%d", fixture.name, form, i), ClientIp: "192.0.2.99", Method: "GET", Uri: "/css-transform//wire/%2e?keep=%2f+%20"}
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
						matchEvidences += len(matched.Evidences)
						finalEvidences += len(final.Evidences)
						wantCount, wantMatch, wantFinal := 0, wafpb.Verdict_VERDICT_ALLOW, wafpb.Verdict_VERDICT_ALLOW
						if tc.block {
							expectedHits++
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
								if evidence.Extra["rule_id"] != "918130" {
									t.Errorf("%s CSS match lost deny rule identity: %v", result.name, evidence)
								}
							}
						}
						if !proto.Equal(h, original) {
							t.Errorf("RPC calls mutated the original HTTP context: got=%v want=%v", h, original)
						}
						if bans := rt.Fusion().Bans(); len(bans) != 0 {
							t.Errorf("CSS transform fixture created IP bans: %+v", bans)
						}
					})
				}
			}
		})
	}
}
