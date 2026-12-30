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

func TestTrimTransformContextWire(t *testing.T) {
	// These declarations match gateway fixtures and are not computed by the
	// transform under test. ASCII hex also keeps invalid UTF-8 out of protobuf strings.
	contexts, calls, expectedHits, matchEvidences, finalEvidences := 0, 0, 0, 0, 0
	defer func() {
		t.Logf("trim RPC: fixtures=12 contexts=%d mTLS calls=%d expected_hits_per_service=%d MatchRules_evidences=%d DetectHTTP_evidences=%d", contexts, calls, expectedHits, matchEvidences, finalEvidences)
		if contexts != 72 || calls != 144 || expectedHits != 18 || matchEvidences != 18 || finalEvidences != 18 {
			t.Errorf("incomplete trim RPC coverage: contexts=%d calls=%d expected_hits=%d MatchRules=%d DetectHTTP=%d want=72/144/18/18/18", contexts, calls, expectedHits, matchEvidences, finalEvidences)
		}
	}()
	for _, f := range []struct {
		name, transform, input, target string
		hit                            bool
	}{
		{"trim_six_ascii_internal_preserved", "trim", "090a0b0c0d2041090a0b0c0d2042200d0c0b0a09", "41090a0b0c0d2042", true},
		{"trim_unicode_preserved", "trim", "20c2a0c285e3808041e38080c285c2a020", "c2a0c285e3808041e38080c285c2a0", true},
		{"trim_old_unicode_output_rejected", "trim", "20c2a0c285e3808041e38080c285c2a020", "41", false},
		{"trim_nul_invalid_preserved", "trim", "200900ff4180c328000c0d", "00ff4180c32800", true},
		{"trimleft_six_ascii_internal_right_preserved", "trimleft", "090a0b0c0d2041090a0b0c0d2042200d0c0b0a09", "41090a0b0c0d2042200d0c0b0a09", true},
		{"trimleft_old_vt_ff_output_rejected", "trimleft", "0b0c204100", "0b0c204100", false},
		{"trimleft_unicode_right_preserved", "trimleft", "20c2a0c285e38080410b0c", "c2a0c285e38080410b0c", true},
		{"trimleft_nul_invalid_right_preserved", "trimleft", "200900ff4180c328000b0c20", "00ff4180c328000b0c20", true},
		{"trimright_six_ascii_internal_left_preserved", "trimright", "090a0b0c0d2041090a0b0c0d2042200d0c0b0a09", "090a0b0c0d2041090a0b0c0d2042", true},
		{"trimright_old_vt_ff_output_rejected", "trimright", "0041200c0b", "0041200c0b", false},
		{"trimright_unicode_left_preserved", "trimright", "0b0c41e38080c285c2a020", "0b0c41e38080c285c2a0", true},
		{"trimright_nul_invalid_left_preserved", "trimright", "200b0c00ff4180c32800090d20", "200b0c00ff4180c32800", true},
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
			body := fmt.Sprintf(`SecRule ARGS:token "@streq %s" "id:918470,phase:2,t:none,t:hexDecode,t:%s,t:hexEncode,deny,status:403,log,msg:'trim wire fixture',severity:'CRITICAL'"`, f.target, f.transform)
			rt.Engine().Load(map[string]string{"trim.conf": body})
			if errs := rt.Engine().Stats().Errors; len(errs) != 0 {
				t.Fatal(errs)
			}
			for _, form := range []bool{false, true} {
				for i, value := range []string{"7e6265666f72657e", f.input, "7e61667465727e"} {
					t.Run(fmt.Sprintf("form_%t/transaction_%d", form, i), func(t *testing.T) {
						block := i == 1 && f.hit
						// The candidate in other must not affect isolated ARGS:token.
						args := "other=" + f.input + "&token=" + value
						h := &wafpb.HTTPContext{SiteId: "site-a", TraceId: fmt.Sprintf("trim-%s-%t-%d", f.name, form, i), ClientIp: "192.0.2.99", Method: "GET", Uri: "/trim//wire/%2e?keep=%2f+%20"}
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
								if e.Extra["rule_id"] != "918470" || e.Confidence != .92 || e.Source != wafpb.ModuleSource_MODULE_RULE_ENGINE {
									t.Errorf("trim match lost deny rule identity: %v", e)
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
							t.Errorf("trim fixture created IP bans: %+v", bans)
						}
					})
				}
			}
		})
	}
}
