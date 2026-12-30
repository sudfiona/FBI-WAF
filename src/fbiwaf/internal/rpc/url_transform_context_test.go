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

func TestURLTransformContextWire(t *testing.T) {
	for _, fixture := range []struct {
		name, transform, input, target string
		match                          bool
	}{
		{"unicode", "urlDecodeUni", "%u0070%u0072ivate", "private", true},
		{"uppercase_unicode", "urlDecodeUni", "%U0050", "P", true},
		{"fullwidth", "urlDecodeUni", "%uff50rivate", "private", true},
		{"low_byte", "urlDecodeUni", "%u0170rivate", "private", true},
		{"standard_malformed", "urlDecode", "bad%zz%41", "bad%zzA", true},
		{"unicode_malformed", "urlDecodeUni", "bad%uZZZZ%41", "bad%uZZZZA", true},
		{"standard_plus", "urlDecode", "a+b%2Bc", "a b+c", true},
		{"unicode_plus", "urlDecodeUni", "a+b%2Bc", "a b+c", true},
		{"standard_leaves_unicode", "urlDecode", "%u0070rivate", "private", false},
		{"unicode_one_pass", "urlDecodeUni", "%25u0070rivate", "private", false},
		{"unicode_two_passes", "urlDecodeUni,t:urlDecodeUni", "%25u0070rivate", "private", true},
		{"standard_then_unicode", "urlDecode,t:urlDecodeUni", "%25u0070rivate", "private", true},
		{"standard_one_pass", "urlDecode", "%2570rivate", "private", false},
		{"standard_two_passes", "urlDecode,t:urlDecode", "%2570rivate", "private", true},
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
			body := fmt.Sprintf(`SecRule ARGS:token "@streq %s" "id:918080,phase:2,t:none,t:%s,deny,status:403,log,msg:'URL transform wire fixture',severity:'CRITICAL'"`, fixture.target, fixture.transform)
			rt.Engine().Load(map[string]string{"url-transform.conf": body})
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
						// Preserve the transform input through the outer HTTP argument layer.
						token := "token=" + url.QueryEscape(tc.value)
						h := &wafpb.HTTPContext{SiteId: "site-a", TraceId: fmt.Sprintf("url-transform-%s-%t-%d", fixture.name, form, i), ClientIp: "192.0.2.98", Method: "GET", Uri: "/url-transform//wire/%2e?keep=%2f+%20"}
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
								if evidence.Extra["rule_id"] != "918080" {
									t.Errorf("%s URL match lost deny rule identity: %v", result.name, evidence)
								}
							}
						}
						if !proto.Equal(h, original) {
							t.Errorf("RPC calls mutated the original HTTP context: got=%v want=%v", h, original)
						}
						if bans := rt.Fusion().Bans(); len(bans) != 0 {
							t.Errorf("URL transform fixture created IP bans: %+v", bans)
						}
					})
				}
			}
		})
	}
}
