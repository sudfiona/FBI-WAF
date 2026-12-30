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

func TestEscapeTransformContextWire(t *testing.T) {
	// ModSecurity's JavaScript and ANSI decoders have distinct byte semantics.
	for _, transform := range []string{"jsDecode", "escapeSeqDecode"} {
		type escapeFixture struct {
			name, input, jsHex, ansiHex string
			match                       bool
		}
		fixtures := []escapeFixture{
			{"normal_unchanged", "normal", "6e6f726d616c", "6e6f726d616c", true},
			{"normal_negative", "normal", "70726976617465", "70726976617465", false},
			{"octal_private", `\160\162\151\166\141\164\145`, "70726976617465", "70726976617465", true},
			{"named_controls", `\a\b\f\n\r\t\v`, "07080c0a0d090b", "07080c0a0d090b", true},
			{"unknown_escapes", `\q\z\8\9`, "717a3839", "717a3839", true},
			{"quoted_punctuation", `\'\"\?`, "27223f", "27223f", true},
			{"double_backslash", `\\`, "5c", "5c", true},
			{"trailing_backslash", `end\`, "656e645c", "656e645c", true},
			{"lowercase_hex", `\x70rivate`, "70726976617465", "70726976617465", true},
			{"uppercase_hex_difference", `\X41`, "583431", "41", true},
			{"octal_777_difference", `\777`, "3f37", "ff", true},
			{"octal_400_difference", `\400`, "2030", "00", true},
			{"unicode_low_byte_difference", `\u0170rivate`, "70726976617465", "7530313730726976617465", true},
			{"unicode_fullwidth_difference", `\uFF50rivate`, "70726976617465", "7546463530726976617465", true},
			{"uppercase_unicode_unknown", `\U0070rivate`, "5530303730726976617465", "5530303730726976617465", true},
			{"malformed_hex", `\x4z`, "78347a", "78347a", true},
			{"malformed_unicode", `\u12z4`, "7531327a34", "7531327a34", true},
			{"single_pass_literal", `\\x41`, "5c783431", "5c783431", true},
			{"single_pass_negative", `\\x41`, "41", "41", false},
		}
		if transform == "escapeSeqDecode" {
			fixtures = append(fixtures,
				escapeFixture{"unicode_not_private", `\u0070rivate`, "70726976617465", "70726976617465", false},
				escapeFixture{"fullwidth_not_private", `\uFF50rivate`, "70726976617465", "70726976617465", false},
			)
		}
		for _, fixture := range fixtures {
			t.Run(transform+"/"+fixture.name, func(t *testing.T) {
				rt, conn := eventWireClient(t, false)
				cfg := *rt.Config()
				cfg.Sites = append(cfg.Sites[:0:0], cfg.Sites...)
				p := rt.FusionPolicy("site-a")
				p.EnableSemantic, p.AutoBanTTLSec = false, 0
				cfg.Sites[0].Fusion = &p
				if err := rt.ReloadChecked(&cfg); err != nil {
					t.Fatal(err)
				}
				target := fixture.jsHex
				if transform == "escapeSeqDecode" {
					target = fixture.ansiHex
				}
				body := fmt.Sprintf(`SecRule ARGS:token "@streq %s" "id:918100,phase:2,t:none,t:%s,t:hexEncode,deny,status:403,log,msg:'escape transform wire fixture',severity:'CRITICAL'"`, target, transform)
				rt.Engine().Load(map[string]string{"escape-transform.conf": body})
				if errs := rt.Engine().Stats().Errors; len(errs) != 0 {
					t.Fatal(errs)
				}
				for _, form := range []bool{false, true} {
					for i, tc := range []struct {
						name, value string
						block       bool
					}{
						{"near_miss", "different", false}, {"transformed", fixture.input, fixture.match}, {"after_hit_near_miss", "different", false},
					} {
						t.Run(fmt.Sprintf("form_%t/%s", form, tc.name), func(t *testing.T) {
							ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
							defer cancel()
							// The outer argument layer preserves literal backslashes for the transform.
							token := "token=" + url.QueryEscape(tc.value)
							h := &wafpb.HTTPContext{SiteId: "site-a", TraceId: fmt.Sprintf("escape-transform-%s-%s-%t-%d", transform, fixture.name, form, i), ClientIp: "192.0.2.100", Method: "GET", Uri: "/escape-transform//wire/%2e?keep=%2f+%20"}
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
									if evidence.Extra["rule_id"] != "918100" {
										t.Errorf("%s escape match lost deny rule identity: %v", result.name, evidence)
									}
								}
							}
							if !proto.Equal(h, original) {
								t.Errorf("RPC calls mutated the original HTTP context: got=%v want=%v", h, original)
							}
							if bans := rt.Fusion().Bans(); len(bans) != 0 {
								t.Errorf("escape fixture created IP bans: %+v", bans)
							}
						})
					}
				}
			})
		}
	}
}
