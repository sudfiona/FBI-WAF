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

func TestBase64TransformContextWire(t *testing.T) {
	// ModSecurity src/utils/base64.cc decode_forgiven_engine consumes sextets
	// continuously across skipped bytes and padding; hexEncode exposes full bytes.
	for _, fixture := range []struct {
		name, transform, input, target string
		match                          bool
	}{
		{"ext_decorated_private", "base64DecodeExt", "cH!JpdmF0ZQ==", "private", true},
		{"ext_standard_padded", "base64DecodeExt", "cHJpdmF0ZQ==", "private", true},
		{"ext_standard_unpadded", "base64DecodeExt", "cHJpdmF0ZQ", "private", true},
		{"ext_whitespace_skipped", "base64DecodeExt", "cH \tJp\r\ndmF0ZQ==", "private", true},
		{"ext_raw_bytes_skipped", "base64DecodeExt", "cH\xffJp\x00dm\x80F0ZQ==", "private", true},
		{"ext_mixed_alphabets", "base64DecodeExt,t:hexEncode", "+/-_", "fbffbf", true},
		{"ext_url_alphabet", "base64DecodeExt,t:hexEncode", "-_8", "fbff", true},
		{"ext_binary_output", "base64DecodeExt,t:hexEncode", "AP+A", "00ff80", true},
		{"ext_partial_sextet_discarded", "base64DecodeExt,t:hexEncode", "YQZ", "6106", true},
		{"ext_final_single_sextet_discarded", "base64DecodeExt", "YWJjZ", "abc", true},
		{"ext_malformed_empty", "base64DecodeExt", "!@#$", "", true},
		{"ext_padding_only_empty", "base64DecodeExt", "====", "", true},
		{"ext_one_sextet_empty", "base64DecodeExt", "A", "", true},
		{"ext_invalid_padding_empty", "base64DecodeExt", "A==B", "", true},
		// Upstream compares the final mapped sextet to '=' (61); '9' maps to 61.
		{"ext_terminal_nine_empty", "base64DecodeExt", "AAAA9", "", true},
		{"ext_terminal_nine_before_punctuation", "base64DecodeExt,t:hexEncode", "AAAA9!", "000000", true},
		{"ext_terminal_eight_discards_sextet", "base64DecodeExt,t:hexEncode", "AAAA8", "000000", true},
		{"ext_padding_does_not_segment", "base64DecodeExt,t:hexEncode", "YQ=Yg", "610620", true},
		{"ext_repeated_padding_does_not_segment", "base64DecodeExt,t:hexEncode", "YQ==Yg==", "610620", true},
		{"ext_padding_not_segmented_ab", "base64DecodeExt", "YQ=Yg", "ab", false},
		{"ext_single_pass_literal", "base64DecodeExt", "Y0hKcGRtRjBaUT09", "cHJpdmF0ZQ==", true},
		{"ext_no_recursive_private", "base64DecodeExt", "Y0hKcGRtRjBaUT09", "private", false},
		{"ext_explicit_second_decode", "base64DecodeExt,t:base64DecodeExt", "Y0hKcGRtRjBaUT09", "private", true},
		{"ordinary_decorated_unchanged", "base64Decode", "cH!JpdmF0ZQ==", "cH!JpdmF0ZQ==", true},
		{"ordinary_decorated_not_private", "base64Decode", "cH!JpdmF0ZQ==", "private", false},
		{"ordinary_standard_private", "base64Decode", "cHJpdmF0ZQ==", "private", true},
		{"encode_low_bytes_roundtrip", "base64Encode,t:base64DecodeExt,t:hexEncode", "\x00\x01\x0f", "00010f", true},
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
			body := fmt.Sprintf(`SecRule ARGS:token "@streq %s" "id:918110,phase:2,t:none,t:%s,deny,status:403,log,msg:'base64 transform wire fixture',severity:'CRITICAL'"`, fixture.target, fixture.transform)
			rt.Engine().Load(map[string]string{"base64-transform.conf": body})
			if errs := rt.Engine().Stats().Errors; len(errs) != 0 {
				t.Fatal(errs)
			}
			for _, form := range []bool{false, true} {
				// Binary/control URI bytes exercise a separate protocol guard.
				if !form && strings.ContainsAny(fixture.input, "\x00\x01\x0f\t\r\n\x80\xff") {
					continue
				}
				for i, tc := range []struct {
					name, value string
					block       bool
				}{{"near_miss", "different", false}, {"transformed", fixture.input, fixture.match}, {"after_hit_near_miss", "different", false}} {
					t.Run(fmt.Sprintf("form_%t/%s", form, tc.name), func(t *testing.T) {
						ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
						defer cancel()
						// Escape the transport layer so ARGS receives the exact binary/text input.
						token := "token=" + url.QueryEscape(tc.value)
						h := &wafpb.HTTPContext{SiteId: "site-a", TraceId: fmt.Sprintf("base64-transform-%s-%t-%d", fixture.name, form, i), ClientIp: "192.0.2.99", Method: "GET", Uri: "/base64-transform//wire/%2e?keep=%2f+%20"}
						if form {
							h.Method = "POST"
							h.Headers = map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
							h.RawBody = []byte(token + "&keep=%2f+%20")
						} else {
							h.Uri += "&" + token
						}
						original := proto.Clone(h)
						matched, err := wafpb.NewRuleEngineServiceClient(conn).MatchRules(ctx, h)
						if err != nil {
							t.Fatal(err)
						}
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
								if evidence.Extra["rule_id"] != "918110" {
									t.Errorf("%s base64 match lost deny rule identity: %v", result.name, evidence)
								}
							}
						}
						if !proto.Equal(h, original) {
							t.Errorf("RPC calls mutated the original HTTP context: got=%v want=%v", h, original)
						}
						if bans := rt.Fusion().Bans(); len(bans) != 0 {
							t.Errorf("base64 transform fixture created IP bans: %+v", bans)
						}
					})
				}
			}
		})
	}
}
