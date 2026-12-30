package rpc

import (
	"context"
	"fmt"
	"net/url"
	"testing"
	"time"

	wafpb "fbiwaf/internal/pb"
	"google.golang.org/protobuf/proto"
)

func TestHexTransformContextWire(t *testing.T) {
	for _, fixture := range []struct {
		name, transform, input, target string
		match                          bool
	}{
		{"encode_plain", "hexEncode", "private", "70726976617465", true},
		{"encode_binary", "hexEncode", "\x00A\x0f", "00410f", true},
		{"encode_binary_near_miss", "hexEncode", "\x00A\x0f", "004110", false},
		{"encode_one", "hexEncode", "\x01", "01", true},
		{"encode_utf8", "hexEncode", "é", "c3a9", true},
		{"encode_legacy_alias", "hextencode", "\x00A\x0f", "00410f", true},
		{"encode_roundtrip", "hexEncode,t:hexDecode", "private", "private", true},
		{"encode_binary_roundtrip", "hexEncode,t:hexDecode,t:hexEncode", "\x00\x01A\x0f", "0001410f", true},
		{"sql_inline", "sqlHexDecode", "left 0x70726976617465 right", "left private right", true},
		{"sql_upper_prefix", "sqlHexDecode", "0X50726976617465", "Private", true},
		{"sql_multiple", "sqlHexDecode", "0x41/0X42/0x43", "A/B/C", true},
		{"sql_adjacent_prefix_consumes_pair", "sqlHexDecode", "0x4140x42", "A@x42", true},
		{"sql_odd_nibble", "sqlHexDecode", "0x414", "A4", true},
		{"sql_local_malformed", "sqlHexDecode", "0x41zz0X42!0x4g", "AzzB!0x4g", true},
		{"sql_unmatched_prefix", "sqlHexDecode", "0x 0X4 0xGG 0x41", "0x 0X4 0xGG A", true},
		{"sql_single_pass", "sqlHexDecode", "0x30783431", "0x41", true},
		{"sql_no_recursive_match", "sqlHexDecode", "0x30783431", "A", false},
		{"sql_bare_hex_unchanged", "sqlHexDecode", "70726976617465", "private", false},
		{"sql_binary_output", "sqlHexDecode,t:hexEncode", "0x0001410f", "0001410f", true},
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
			body := fmt.Sprintf(`SecRule ARGS:token "@streq %s" "id:918090,phase:2,t:none,t:%s,deny,status:403,log,msg:'hex transform wire fixture',severity:'CRITICAL'"`, fixture.target, fixture.transform)
			rt.Engine().Load(map[string]string{"hex-transform.conf": body})
			if errs := rt.Engine().Stats().Errors; len(errs) != 0 {
				t.Fatal(errs)
			}
			for _, form := range []bool{false, true} {
				for i, tc := range []struct {
					name, value string
					block       bool
				}{{"near_miss", "different", false}, {"transformed", fixture.input, fixture.match}, {"after_hit_near_miss", "different", false}} {
					t.Run(fmt.Sprintf("form_%t/%s", form, tc.name), func(t *testing.T) {
						ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
						defer cancel()
						// Escape the transport layer so ARGS receives the exact binary/text input.
						token := "token=" + url.QueryEscape(tc.value)
						h := &wafpb.HTTPContext{SiteId: "site-a", TraceId: fmt.Sprintf("hex-transform-%s-%t-%d", fixture.name, form, i), ClientIp: "192.0.2.99", Method: "GET", Uri: "/hex-transform//wire/%2e?keep=%2f+%20"}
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
								if evidence.Extra["rule_id"] != "918090" {
									t.Errorf("%s hex match lost deny rule identity: %v", result.name, evidence)
								}
							}
						}
						if !proto.Equal(h, original) {
							t.Errorf("RPC calls mutated the original HTTP context: got=%v want=%v", h, original)
						}
						if bans := rt.Fusion().Bans(); len(bans) != 0 {
							t.Errorf("hex transform fixture created IP bans: %+v", bans)
						}
					})
				}
			}
		})
	}
}
