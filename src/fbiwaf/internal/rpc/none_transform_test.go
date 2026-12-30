package rpc

import (
	"context"
	"fmt"
	"math"
	"net/url"
	"testing"
	"time"

	wafpb "fbiwaf/internal/pb"
	"google.golang.org/protobuf/proto"
)

func TestNoneTransformContextWire(t *testing.T) {
	// These declarations have the same semantic expectations as the gateway
	// fixtures. No transform helper computes the expected verdicts.
	contexts, calls, expectedHits, matchEvidences, finalEvidences := 0, 0, 0, 0, 0
	defer func() {
		t.Logf("none RPC: fixtures=12 contexts=%d mTLS calls=%d expected_hits_per_service=%d MatchRules_evidences=%d DetectHTTP_evidences=%d", contexts, calls, expectedHits, matchEvidences, finalEvidences)
	}()
	for _, f := range []struct {
		name, transforms, input, target string
		hit, negate, chain              bool
	}{
		{"case_reset_hit", "t:lowercase,t:none", "PRIVATE", "PRIVATE", true, false, false},
		{"case_reset_miss", "t:lowercase,t:none", "PRIVATE", "private", false, false, false},
		{"decode_cancelled_hit", "t:urlDecode,t:none", "%70rivate", "%70rivate", true, false, false},
		{"decode_cancelled_miss", "t:urlDecode,t:none", "%70rivate", "private", false, false, false},
		{"last_reset_wins", "t:lowercase,t:none,t:uppercase,T:NoNe", "PrIvAtE", "PrIvAtE", true, false, false},
		{"decode_after_reset", "t:lowercase,t:NoNe,t:urlDecode", "%50RIVATE", "PRIVATE", true, false, false},
		{"lowercase_after_reset", "t:uppercase,t:none,t:lowercase", "PrIvAtE", "private", true, false, false},
		{"negation_hit", "t:lowercase,t:none", "PRIVATE", "private", true, true, false},
		{"negation_miss", "t:lowercase,t:none", "PRIVATE", "PRIVATE", false, true, false},
		{"chain_child_reset_hit", "t:lowercase,t:none", "PRIVATE", "PRIVATE", true, false, true},
		{"chain_child_reset_miss", "t:lowercase,t:none", "PRIVATE", "private", false, false, true},
		{"none_only_control", "T:NoNe", "PrIvAtE", "PrIvAtE", true, false, false},
	} {
		t.Run(f.name, func(t *testing.T) {
			rt, conn := eventWireClient(t, false)
			cfg := *rt.Config()
			cfg.Sites = append(cfg.Sites[:0:0], cfg.Sites...)
			p := rt.FusionPolicy("site-a")
			p.EnableSemantic, p.AutoBanTTLSec = false, 0
			cfg.Sites[0].Fusion = &p
			if err := rt.ReloadChecked(&cfg); err != nil {
				t.Fatal(err)
			}
			op := "@streq"
			if f.negate {
				op = "!" + op
			}
			body := fmt.Sprintf(`SecRule ARGS:token "%s %s" "id:918300,phase:2,%s,deny,status:403,log,msg:'none wire fixture',severity:'CRITICAL'"`, op, f.target, f.transforms)
			if f.chain {
				body = `SecRule ARGS:gate "@streq ready" "id:918300,phase:2,t:none,deny,status:403,log,msg:'none chain fixture',severity:'CRITICAL',chain"` + "\n" +
					fmt.Sprintf(`SecRule ARGS:token "%s %s" "%s"`, op, f.target, f.transforms)
			}
			rt.Engine().Load(map[string]string{"none.conf": body})
			if errs := rt.Engine().Stats().Errors; len(errs) != 0 {
				t.Fatal(errs)
			}
			for _, form := range []bool{false, true} {
				control := "~near-miss~"
				if f.negate {
					control = f.target
				}
				for i, value := range []string{control, f.input, control} {
					t.Run(fmt.Sprintf("form_%t/transaction_%d", form, i), func(t *testing.T) {
						block := i == 1 && f.hit
						args := "gate=ready&other=" + url.QueryEscape(f.input) + "&token=" + url.QueryEscape(value)
						h := &wafpb.HTTPContext{SiteId: "site-a", TraceId: fmt.Sprintf("none-%s-%t-%d", f.name, form, i), ClientIp: "192.0.2.99", Method: "GET", Uri: "/none//wire/%2e?keep=%2f+%20"}
						if form {
							h.Method = "POST"
							h.Headers = map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
							h.RawBody = []byte(args + "&keep=%2f+%20")
						} else {
							h.Uri += "&" + args
						}
						original := proto.Clone(h)
						ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
						defer cancel()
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
						count := 0
						mv, fv := wafpb.Verdict_VERDICT_ALLOW, wafpb.Verdict_VERDICT_ALLOW
						score, confidence := 0.0, 0.0
						if block {
							expectedHits++
							count, mv, fv = 1, wafpb.Verdict_VERDICT_OBSERVE, wafpb.Verdict_VERDICT_BLOCK
							score, confidence = .23, .92
						}
						if len(matched.Evidences) != count || len(final.Evidences) != count || matched.Verdict != mv || final.Verdict != fv || math.Abs(final.Score-score) > 1e-12 || matched.Confidence != confidence || final.BlockTtlSec != 0 {
							t.Errorf("value=%q MatchRules=%v DetectHTTP=%v want_count=%d score=%g confidence=%g TTL=0", value, matched, final, count, score, confidence)
						}
						for _, es := range [][]*wafpb.Evidence{matched.Evidences, final.Evidences} {
							for _, e := range es {
								if e.Extra["rule_id"] != "918300" || e.Confidence != .92 || e.Source != wafpb.ModuleSource_MODULE_RULE_ENGINE {
									t.Errorf("match lost deny rule identity: %v", e)
								}
							}
						}
						if matched.TraceId != h.TraceId || final.TraceId != h.TraceId || final.SiteId != h.SiteId {
							t.Error("RPC response lost request identity")
						}
						if !proto.Equal(h, original) {
							t.Errorf("RPC calls mutated original HTTP context: got=%v want=%v", h, original)
						}
						if bans := rt.Fusion().Bans(); len(bans) != 0 {
							t.Errorf("none fixture created IP bans: %+v", bans)
						}
					})
				}
			}
		})
	}
}
