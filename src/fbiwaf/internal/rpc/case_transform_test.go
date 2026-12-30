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

func TestCaseTransformContextWire(t *testing.T) {
	// These declarations match gateway fixtures and are not computed by the
	// transform under test. ASCII hex also keeps invalid UTF-8 out of protobuf strings.
	contexts, calls, expectedHits, matchEvidences, finalEvidences := 0, 0, 0, 0, 0
	defer func() {
		t.Logf("case RPC: fixtures=12 contexts=%d mTLS calls=%d expected_hits_per_service=%d MatchRules_evidences=%d DetectHTTP_evidences=%d", contexts, calls, expectedHits, matchEvidences, finalEvidences)
	}()
	for _, f := range []struct {
		name, transform, input, target string
		hit                            bool
	}{
		{"lower_ascii", "lowercase", "41625a7a30395f00", "61627a7a30395f00", true},
		{"upper_ascii", "uppercase", "41625a7a30395f00", "41425a5a30395f00", true},
		{"lower_ascii_original_rejected", "lowercase", "41625a7a30395f00", "41625a7a30395f00", false},
		{"upper_ascii_original_rejected", "uppercase", "41625a7a30395f00", "41625a7a30395f00", false},
		{"lower_unicode_preserved", "lowercase", "41e284aac389cea3c5bf5a", "61e284aac389cea3c5bf7a", true},
		{"lower_unicode_fold_rejected", "lowercase", "41e284aac389cea3c5bf5a", "616bc3a9cf83c5bf7a", false},
		{"upper_unicode_preserved", "uppercase", "61c5bfc3a9cf83e284aa7a", "41c5bfc3a9cf83e284aa5a", true},
		{"upper_unicode_fold_rejected", "uppercase", "61c5bfc3a9cf83e284aa7a", "4153c389cea3e284aa5a", false},
		{"lower_invalid_utf8_preserved", "lowercase", "ff410080c3285a", "ff610080c3287a", true},
		{"lower_invalid_utf8_replacement_rejected", "lowercase", "ff410080c3285a", "efbfbd6100efbfbdefbfbd287a", false},
		{"upper_invalid_utf8_preserved", "uppercase", "ff610080c3287a", "ff410080c3285a", true},
		{"upper_invalid_utf8_replacement_rejected", "uppercase", "ff610080c3287a", "efbfbd4100efbfbdefbfbd285a", false},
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
			body := fmt.Sprintf(`SecRule ARGS:token "@streq %s" "id:918460,phase:2,t:none,t:hexDecode,t:%s,t:hexEncode,deny,status:403,log,msg:'case wire fixture',severity:'CRITICAL'"`, f.target, f.transform)
			rt.Engine().Load(map[string]string{"case.conf": body})
			if errs := rt.Engine().Stats().Errors; len(errs) != 0 {
				t.Fatal(errs)
			}
			for _, form := range []bool{false, true} {
				for i, value := range []string{"7e6265666f72657e", f.input, "7e61667465727e"} {
					t.Run(fmt.Sprintf("form_%t/transaction_%d", form, i), func(t *testing.T) {
						block := i == 1 && f.hit
						// The candidate in other must not affect isolated ARGS:token.
						args := "other=" + f.input + "&token=" + value
						h := &wafpb.HTTPContext{SiteId: "site-a", TraceId: fmt.Sprintf("case-%s-%t-%d", f.name, form, i), ClientIp: "192.0.2.99", Method: "GET", Uri: "/case//wire/%2e?keep=%2f+%20"}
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
								if e.Extra["rule_id"] != "918460" || e.Confidence != .92 || e.Source != wafpb.ModuleSource_MODULE_RULE_ENGINE {
									t.Errorf("case match lost deny rule identity: %v", e)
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
							t.Errorf("case fixture created IP bans: %+v", bans)
						}
					})
				}
			}
		})
	}
}
