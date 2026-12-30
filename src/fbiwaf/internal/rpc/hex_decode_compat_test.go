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

func TestHexDecodeCompatContextWire(t *testing.T) {
	// Pinned ModSecurity 98f35453fc7e555bf7e2a1ed663e4b908bbada55:
	// https://raw.githubusercontent.com/owasp-modsecurity/ModSecurity/98f35453fc7e555bf7e2a1ed663e4b908bbada55/src/utils/string.h
	// xsingle2c(b) is b >= 'A' ? ((b & 0xdf) - 'A') + 10 : b - '0'.
	// x2c uses unsigned-byte *16 + second, wrapping modulo 256.
	// Literal expected bytes include malformed pairs; no VALID_HEX gate applies.
	// sqlHexDecode and the historical sqllhexdecode retain their separate semantics.
	contexts, calls, expectedHits, matchEvidences, finalEvidences := 0, 0, 0, 0, 0
	defer func() {
		t.Logf("hexDecode compatibility RPC: fixtures=23 contexts=%d mTLS calls=%d expected_hits_per_service=%d MatchRules_evidences=%d DetectHTTP_evidences=%d", contexts, calls, expectedHits, matchEvidences, finalEvidences)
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
			body := fmt.Sprintf(`SecRule ARGS:token "@streq %s" "id:918140,phase:2,t:none,t:%s,deny,status:403,log,msg:'hexDecode compatibility transform wire fixture',severity:'CRITICAL'"`, fixture.target, fixture.transform)
			rt.Engine().Load(map[string]string{"hex-decode-compat.conf": body})
			if errs := rt.Engine().Stats().Errors; len(errs) != 0 {
				t.Fatal(errs)
			}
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
					t.Run(fmt.Sprintf("form_%t/%s", form, tc.name), func(t *testing.T) {
						ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
						defer cancel()
						// Exact candidates in other arguments must never bypass ARGS:token.
						token := "token=" + url.QueryEscape(tc.value) + "&other=" + url.QueryEscape(fixture.input)
						h := &wafpb.HTTPContext{SiteId: "site-a", TraceId: fmt.Sprintf("hex-decode-compat-%s-%t-%d", fixture.name, form, i), ClientIp: "192.0.2.99", Method: "GET", Uri: "/hex-decode-compat//wire/%2e?keep=%2f+%20"}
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
								if evidence.Extra["rule_id"] != "918140" {
									t.Errorf("%s hexDecode compatibility match lost deny rule identity: %v", result.name, evidence)
								}
							}
						}
						if !proto.Equal(h, original) {
							t.Errorf("RPC calls mutated the original HTTP context: got=%v want=%v", h, original)
						}
						if bans := rt.Fusion().Bans(); len(bans) != 0 {
							t.Errorf("hexDecode compatibility transform fixture created IP bans: %+v", bans)
						}
					})
				}
			}
		})
	}
}
