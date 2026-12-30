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

func TestWhitespaceTransformContextWire(t *testing.T) {
	// These declarations match gateway fixtures and are not computed by the
	// transform under test. ASCII hex also keeps invalid UTF-8 out of protobuf strings.
	// Removal deletes individual c2 and a0 bytes anywhere: c285 -> 85 and c2a1 -> a1; raw 85 and e38080 survive.
	contexts, calls, expectedHits, matchEvidences, finalEvidences := 0, 0, 0, 0, 0
	defer func() {
		t.Logf("whitespace RPC: fixtures=12 contexts=%d mTLS calls=%d expected_hits_per_service=%d MatchRules_evidences=%d DetectHTTP_evidences=%d", contexts, calls, expectedHits, matchEvidences, finalEvidences)
		if contexts != 72 || calls != 144 || expectedHits != 16 || matchEvidences != 16 || finalEvidences != 16 {
			t.Errorf("incomplete whitespace RPC coverage: contexts=%d calls=%d expected_hits=%d MatchRules=%d DetectHTTP=%d want=72/144/16/16/16", contexts, calls, expectedHits, matchEvidences, finalEvidences)
		}
	}()
	for _, f := range []struct {
		name, transform, input, target string
		hit                            bool
	}{
		{"compress_ascii_runs_including_edges", "compressWhitespace", "090a0b0c0d204109200a42200d0c0b0a09", "2041204220", true},
		{"compress_all_ascii_space_to_one", "compressWhitespace", "090a0b0c0d2020", "20", true},
		{"compress_old_trimmed_output_rejected", "compressWhitespace", "090a0b0c0d204109200a42200d0c0b0a09", "412042", false},
		{"compress_unicode_preserved", "compressWhitespace", "41c2a0c285e3808042090a43", "41c2a0c285e38080422043", true},
		{"compress_old_unicode_fold_rejected", "compressWhitespace", "41c2a0c285e3808042090a43", "4120422043", false},
		{"compress_nul_invalid_preserved", "compressWhitespace", "200900ff4180c328000c0d", "2000ff4180c3280020", true},
		{"remove_nbsp_and_individual_c2_a0_bytes", "removeWhitespace", "41c2a042c243a044", "41424344", true},
		{"remove_c285_c2a1_leave_fragments", "removeWhitespace", "41c28542c2a143", "418542a143", true},
		{"remove_other_unicode_raw85_preserved", "removeWhitespace", "4185e3808042090a43", "4185e380804243", true},
		{"remove_old_unicode_fields_output_rejected", "removeWhitespace", "4185e3808042090a43", "41854243", false},
		{"remove_ascii_nul_invalid_preserved", "removeWhitespace", "090a0b0c0d204100ff85204200", "4100ff854200", true},
		{"remove_old_individual_byte_preservation_rejected", "removeWhitespace", "41c2a042c243a044", "4142c243a044", false},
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
			body := fmt.Sprintf(`SecRule ARGS:token "@streq %s" "id:918480,phase:2,t:none,t:hexDecode,t:%s,t:hexEncode,deny,status:403,log,msg:'whitespace wire fixture',severity:'CRITICAL'"`, f.target, f.transform)
			rt.Engine().Load(map[string]string{"whitespace.conf": body})
			if errs := rt.Engine().Stats().Errors; len(errs) != 0 {
				t.Fatal(errs)
			}
			for _, form := range []bool{false, true} {
				for i, value := range []string{"7e6265666f72657e", f.input, "7e61667465727e"} {
					t.Run(fmt.Sprintf("form_%t/transaction_%d", form, i), func(t *testing.T) {
						block := i == 1 && f.hit
						// The candidate in other must not affect isolated ARGS:token.
						args := "other=" + f.input + "&token=" + value
						h := &wafpb.HTTPContext{SiteId: "site-a", TraceId: fmt.Sprintf("whitespace-%s-%t-%d", f.name, form, i), ClientIp: "192.0.2.99", Method: "GET", Uri: "/whitespace//wire/%2e?keep=%2f+%20"}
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
								if e.Extra["rule_id"] != "918480" || e.Confidence != .92 || e.Source != wafpb.ModuleSource_MODULE_RULE_ENGINE {
									t.Errorf("whitespace match lost deny rule identity: %v", e)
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
							t.Errorf("whitespace fixture created IP bans: %+v", bans)
						}
					})
				}
			}
		})
	}
}
