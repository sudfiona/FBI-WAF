package rpc

import (
	"context"
	"fmt"
	"math"
	"math/rand"
	"reflect"
	"testing"
	"time"

	wafpb "fbiwaf/internal/pb"
	"google.golang.org/protobuf/proto"
)

func TestLoadOrderContextWire(t *testing.T) {
	contexts, calls, hits, matchEvidence, finalEvidence, reloads := 0, 0, 0, 0, 0, 0
	defer func() {
		t.Logf("load order RPC: reloads=%d contexts=%d mTLS_calls=%d expected_hits_per_service=%d MatchRules_evidences=%d DetectHTTP_evidences=%d", reloads, contexts, calls, hits, matchEvidence, finalEvidence)
	}()
	for _, fixture := range []string{"macro", "allow_before_deny"} {
		t.Run(fixture, func(t *testing.T) {
			rt, conn := eventWireClient(t, false)
			cfg := *rt.Config()
			cfg.Sites = append(cfg.Sites[:0:0], cfg.Sites...)
			p := rt.FusionPolicy("site-a")
			p.EnableSemantic, p.AutoBanTTLSec = false, 0
			cfg.Sites[0].Fusion = &p
			if err := rt.ReloadChecked(&cfg); err != nil {
				t.Fatal(err)
			}
			names := []string{"00-init.conf", "10-guard.conf", "20-empty.conf", "30-empty.conf", "40-empty.conf", "50-empty.conf", "60-empty.conf", "70-empty.conf"}
			bodies := map[string]string{"00-init.conf": `SecAction "id:999999,phase:2,pass,nolog,noscore,setvar:tx.target=hit"`, "10-guard.conf": `SecRule ARGS:token "@streq %{tx.target}" "id:1,phase:2,deny,status:403,log,msg:'ordered macro',severity:'CRITICAL'"`}
			if fixture == "allow_before_deny" {
				bodies["00-init.conf"] = `SecRule ARGS:token "@streq hit" "id:999999,phase:2,allow,noscore,nolog"`
				bodies["10-guard.conf"] = `SecRule ARGS:token "@streq hit" "id:1,phase:2,deny,status:403,log,msg:'ordered deny',severity:'CRITICAL'"`
			}
			for reload := 0; reload < 64; reload++ {
				files := map[string]string{}
				for _, i := range rand.New(rand.NewSource(int64(reload + 1))).Perm(len(names)) {
					files[names[i]] = bodies[names[i]]
				}
				rt.Engine().Load(files)
				reloads++
				if s := rt.Engine().Stats(); len(s.Errors) != 0 {
					t.Fatal(s.Errors)
				} else if !reflect.DeepEqual(s.Files, names) {
					t.Errorf("reload=%d Files=%v want=%v", reload, s.Files, names)
				}
				for _, form := range []bool{false, true} {
					for _, hit := range []bool{false, true, false} {
						token := "miss"
						if hit {
							token = "hit"
						}
						h := &wafpb.HTTPContext{SiteId: "site-a", TraceId: fmt.Sprintf("order-%s-%d", fixture, contexts), ClientIp: "192.0.2.101", Method: "GET", Uri: "/order//wire/%2e?keep=%2f+%20"}
						if form {
							h.Method = "POST"
							h.Headers = map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
							h.RawBody = []byte("token=" + token + "&keep=%2f+%20")
						} else {
							h.Uri += "&token=" + token
						}
						original := proto.Clone(h)
						contexts++
						ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
						calls++
						matched, err := wafpb.NewRuleEngineServiceClient(conn).MatchRules(ctx, h)
						if err != nil {
							cancel()
							t.Fatal(err)
						}
						calls++
						final, err := wafpb.NewWafSchedulerServiceClient(conn).DetectHTTP(ctx, h)
						cancel()
						if err != nil {
							t.Fatal(err)
						}
						matchEvidence += len(matched.Evidences)
						finalEvidence += len(final.Evidences)
						count, mv, fv := 0, wafpb.Verdict_VERDICT_ALLOW, wafpb.Verdict_VERDICT_ALLOW
						if hit {
							count, mv, fv = 1, wafpb.Verdict_VERDICT_OBSERVE, wafpb.Verdict_VERDICT_BLOCK
							hits++
						}
						if matched.Verdict != mv || final.Verdict != fv || len(matched.Evidences) != count || len(final.Evidences) != count {
							t.Errorf("reload=%d form=%t token=%s MatchRules=%v DetectHTTP=%v", reload, form, token, matched, final)
						}
						for _, es := range [][]*wafpb.Evidence{matched.Evidences, final.Evidences} {
							for _, e := range es {
								if e.Extra["rule_id"] != "1" || e.Confidence != .92 {
									t.Errorf("wrong rule identity: %v", e)
								}
							}
						}
						wantScore, wantConfidence := 0.0, 0.0
						if hit {
							wantScore, wantConfidence = .23, .92
						}
						if math.Abs(final.Score-wantScore) > 1e-12 || matched.Confidence != wantConfidence {
							t.Errorf("incorrect final score hit=%t: %v", hit, final)
						}
						if final.BlockTtlSec != 0 {
							t.Errorf("unexpected ban TTL: %v", final)
						}
						if !proto.Equal(h, original) {
							t.Errorf("input protobuf mutated: got=%v want=%v", h, original)
						}
					}
				}
			}
			if bans := rt.Fusion().Bans(); len(bans) != 0 {
				t.Errorf("unexpected bans: %v", bans)
			}
		})
	}
}
