package rpc

import (
	"context"
	"fmt"
	"testing"
	"time"

	wafpb "fbiwaf/internal/pb"
)

func TestSecRuleChainContextWire(t *testing.T) {
	for _, nodes := range []int{2, 3} {
		t.Run(fmt.Sprintf("nodes_%d", nodes), func(t *testing.T) {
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
			body := `SecRule REQUEST_METHOD "@streq POST" "id:918051,phase:2,deny,status:403,log,msg:'chain wire fixture',severity:'CRITICAL',setvar:tx.inbound_anomaly_score=+5,chain"` + "\n"
			if nodes == 3 {
				body += `SecRule ARGS:token "@streq hit" "nolog,chain"` + "\n"
				body += `SecRule ARGS:tail "@streq hit" "nolog"`
			} else {
				body += `SecRule ARGS:token "@streq hit" "nolog"`
			}
			rt.Engine().Load(map[string]string{"chain.conf": body})
			if errs := rt.Engine().Stats().Errors; len(errs) != 0 {
				t.Fatal(errs)
			}
			cases := []struct {
				name, method, query string
				block               bool
			}{
				{"root_only", "POST", "token=miss&tail=hit", false},
				{"children_only", "GET", "token=hit&tail=hit", false},
				{"all_match", "POST", "token=hit&tail=hit", true},
				{"after_hit_root_only", "POST", "token=miss&tail=hit", false},
				{"after_hit_children_only", "GET", "token=hit&tail=hit", false},
			}
			if nodes == 3 {
				cases = append(cases, struct {
					name, method, query string
					block               bool
				}{"tail_miss", "POST", "token=hit&tail=miss", false})
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()
					h := &wafpb.HTTPContext{SiteId: "site-a", TraceId: fmt.Sprintf("chain-wire-%d-%s", nodes, tc.name), ClientIp: "192.0.2.95", Method: tc.method, Uri: "/chain?" + tc.query}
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
						t.Errorf("MatchRules: evidences=%d want=%d verdict=%v want=%v", len(matched.Evidences), wantCount, matched.Verdict, wantMatch)
					}
					if len(final.Evidences) != wantCount || final.Verdict != wantFinal {
						t.Errorf("DetectHTTP: evidences=%d want=%d verdict=%v want=%v", len(final.Evidences), wantCount, final.Verdict, wantFinal)
					}
					if len(matched.Evidences) == 1 && matched.Evidences[0].Extra["rule_id"] != "918051" {
						t.Errorf("MatchRules finding lost root identity: %v", matched)
					}
					if len(final.Evidences) == 1 && final.Evidences[0].Extra["rule_id"] != "918051" {
						t.Errorf("DetectHTTP finding lost root identity: %v", final)
					}
					if bans := rt.Fusion().Bans(); len(bans) != 0 {
						t.Errorf("chain fixture created IP bans: %+v", bans)
					}
				})
			}
		})
	}
}
