package rpc

import (
	"context"
	"fmt"
	"math"
	"testing"
	"time"

	wafpb "fbiwaf/internal/pb"
	"google.golang.org/protobuf/proto"
)

// ModSecurity v3.0.14 parity_even_7bit.h counts ALL EIGHT input bits before setting bit 7.
// Literal outputs cover byte order, NUL, invalid UTF-8, and Unicode bytes; no Transform oracle.
func TestParityTransformContextWire(t *testing.T) {
	contexts, calls, expectedHits, matchEvidences, finalEvidences := 0, 0, 0, 0, 0
	defer func() {
		t.Logf("parity RPC: fixtures=12 contexts=%d mTLS calls=%d expected_hits_per_service=%d MatchRules_evidences=%d DetectHTTP_evidences=%d", contexts, calls, expectedHits, matchEvidences, finalEvidences)
		if contexts != 72 || calls != 144 || expectedHits != 16 || matchEvidences != 16 || finalEvidences != 16 {
			t.Errorf("incomplete parity RPC coverage: contexts=%d calls=%d expected_hits=%d MatchRules=%d DetectHTTP=%d want=72/144/16/16/16", contexts, calls, expectedHits, matchEvidences, finalEvidences)
		}
	}()
	for _, f := range []struct {
		name, transform, input, target string
		hit                            bool
	}{
		{"even_all_eight_bits", "parityEven7bit", "00018081ff", "008180017f", true},
		{"even_unicode_bytes", "parityEven7bit", "c2a0e4b8ad", "c2206438ad", true},
		{"even_nul_invalid_utf8", "parityEven7bit", "00ffc32880", "007f432880", true},
		{"even_repeated_order", "parityEven7bit", "01810181", "81018101", true},
		{"even_identity_rejected", "parityEven7bit", "00018081ff", "00018081ff", false},
		{"even_low_seven_parity_rejected", "parityEven7bit", "00018081ff", "00810081ff", false},
		{"odd_all_eight_bits", "parityOdd7bit", "00018081ff", "80010081ff", true},
		{"odd_unicode_bytes", "parityOdd7bit", "c2a0e4b8ad", "42a0e4b82d", true},
		{"odd_nul_invalid_utf8", "parityOdd7bit", "00ffc32880", "80ffc3a800", true},
		{"odd_repeated_order", "parityOdd7bit", "00800080", "80008000", true},
		{"odd_identity_rejected", "parityOdd7bit", "00018081ff", "00018081ff", false},
		{"odd_low_seven_parity_rejected", "parityOdd7bit", "00018081ff", "800180017f", false},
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
			body := fmt.Sprintf(`SecRule ARGS:token "@streq %s" "id:918490,phase:2,t:none,t:hexDecode,t:%s,t:hexEncode,deny,status:403,log,msg:'parity wire fixture',severity:'CRITICAL'"`, f.target, f.transform)
			rt.Engine().Load(map[string]string{"parity.conf": body})
			if errs := rt.Engine().Stats().Errors; len(errs) != 0 {
				t.Fatal(errs)
			}
			for _, form := range []bool{false, true} {
				for i, value := range []string{"7e6265666f72657e", f.input, "7e61667465727e"} {
					t.Run(fmt.Sprintf("form_%t/transaction_%d", form, i), func(t *testing.T) {
						block := i == 1 && f.hit
						// The candidate in other must not affect isolated ARGS:token.
						args := "other=" + f.input + "&token=" + value
						h := &wafpb.HTTPContext{SiteId: "site-a", TraceId: fmt.Sprintf("parity-%s-%t-%d", f.name, form, i), ClientIp: "192.0.2.99", Method: "GET", Uri: "/parity//wire/%2e?keep=%2f+%20"}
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
							t.Errorf("hex=%q MatchRules=%v DetectHTTP=%v want_count=%d score=%g confidence=%g TTL=0", value, matched, final, count, score, confidence)
						}
						for _, es := range [][]*wafpb.Evidence{matched.Evidences, final.Evidences} {
							for _, e := range es {
								if e.Extra["rule_id"] != "918490" || e.Confidence != .92 || e.Source != wafpb.ModuleSource_MODULE_RULE_ENGINE {
									t.Errorf("parity match lost deny rule identity: %v", e)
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
							t.Errorf("parity fixture created IP bans: %+v", bans)
						}
					})
				}
			}
		})
	}
}
