package rpc

import (
	"context"
	"fmt"
	"testing"
	"time"

	wafpb "fbiwaf/internal/pb"
)

func TestTXMacroContextWire(t *testing.T) {
	for _, fixture := range []struct {
		name, macro, copied string
	}{
		{"dot_group", "%{tx.1}", "hit"},
		{"colon_group", "%{TX:1}", "hit"},
		{"dot_full_match", "%{tx.0}", "prefix-hit"},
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
			body := fmt.Sprintf(`SecRule ARGS:token "@rx ^prefix-(hit)$" "id:918060,phase:2,pass,noscore,severity:'INFO',capture,setvar:tx.copied=%s"
SecRule TX:copied "@streq %s" "id:918061,phase:2,deny,status:403,log,msg:'TX macro wire fixture',severity:'CRITICAL'"`, fixture.macro, fixture.copied)
			rt.Engine().Load(map[string]string{"tx-macro.conf": body})
			if errs := rt.Engine().Stats().Errors; len(errs) != 0 {
				t.Fatal(errs)
			}
			for i, block := range []bool{false, true, false, true, false} {
				t.Run(fmt.Sprintf("transaction_%d", i), func(t *testing.T) {
					token := "prefix-miss"
					if block {
						token = "prefix-hit"
					}
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()
					h := &wafpb.HTTPContext{SiteId: "site-a", TraceId: fmt.Sprintf("tx-macro-%s-%d", fixture.name, i), ClientIp: "192.0.2.96", Method: "GET", Uri: "/tx-macro?token=" + token}
					matched, err := wafpb.NewRuleEngineServiceClient(conn).MatchRules(ctx, h)
					if err != nil {
						t.Fatal(err)
					}
					final, err := wafpb.NewWafSchedulerServiceClient(conn).DetectHTTP(ctx, h)
					if err != nil {
						t.Fatal(err)
					}
					wantMatch, wantFinal := wafpb.Verdict_VERDICT_ALLOW, wafpb.Verdict_VERDICT_ALLOW
					if block {
						wantMatch, wantFinal = wafpb.Verdict_VERDICT_OBSERVE, wafpb.Verdict_VERDICT_BLOCK
					}
					if matched.Verdict != wantMatch || final.Verdict != wantFinal {
						t.Errorf("token=%s: MatchRules verdict=%v want=%v; DetectHTTP verdict=%v want=%v", token, matched.Verdict, wantMatch, final.Verdict, wantFinal)
					}
					for _, result := range []struct {
						name      string
						evidences []*wafpb.Evidence
					}{{"MatchRules", matched.Evidences}, {"DetectHTTP", final.Evidences}} {
						foundDeny := false
						for _, evidence := range result.evidences {
							if evidence.Extra["rule_id"] == "918061" {
								foundDeny = true
							}
						}
						if foundDeny != block || (!block && len(result.evidences) != 0) {
							t.Errorf("%s: deny evidence=%t want=%t evidences=%v", result.name, foundDeny, block, result.evidences)
						}
					}
					if bans := rt.Fusion().Bans(); len(bans) != 0 {
						t.Errorf("TX fixture created IP bans: %+v", bans)
					}
				})
			}
		})
	}
}
