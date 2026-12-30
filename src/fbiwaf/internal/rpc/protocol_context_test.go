package rpc

import (
	"context"
	"fmt"
	"testing"
	"time"

	wafpb "fbiwaf/internal/pb"
)

func TestHTTPProtocolContextWire(t *testing.T) {
	// The protobuf HTTPContext has no protocol field. Its reconstructed business
	// request is HTTP/1.1 even though the authenticated gRPC transport uses HTTP/2.
	// IsHttps describes that business request's scheme, not its protocol version.
	for _, https := range []bool{false, true} {
		scheme, otherScheme := "http", "https"
		if https {
			scheme, otherScheme = "https", "http"
		}
		for _, tc := range []struct {
			name, variable, value string
			block                 bool
		}{
			{"protocol_http1", "REQUEST_PROTOCOL", "HTTP/1.1", true},
			{"protocol_not_grpc_transport", "REQUEST_PROTOCOL", "HTTP/2.0", false},
			{"protocol_is_not_http_scheme", "REQUEST_PROTOCOL", "http", false},
			{"protocol_is_not_https_scheme", "REQUEST_PROTOCOL", "https", false},
			{"scheme_exact", "REQUEST_SCHEME", scheme, true},
			{"scheme_other", "REQUEST_SCHEME", otherScheme, false},
			{"scheme_is_not_protocol", "REQUEST_SCHEME", "HTTP/1.1", false},
		} {
			t.Run(fmt.Sprintf("https_%t/%s", https, tc.name), func(t *testing.T) {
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
				rt.Engine().Load(map[string]string{"protocol.conf": fmt.Sprintf(`SecRule %s "@streq %s" "id:918031,phase:1,deny,status:403,log,msg:'protocol wire fixture',severity:'CRITICAL',setvar:tx.inbound_anomaly_score=+5"`, tc.variable, tc.value)})
				if errs := rt.Engine().Stats().Errors; len(errs) != 0 {
					t.Fatal(errs)
				}
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				h := &wafpb.HTTPContext{SiteId: "site-a", TraceId: "protocol-wire-" + tc.name, ClientIp: "192.0.2.93", Method: "GET", Uri: "/inspect", IsHttps: https}
				matched, err := wafpb.NewRuleEngineServiceClient(conn).MatchRules(ctx, h)
				if err != nil {
					t.Fatal(err)
				}
				assertNoEventEffects(t, rt)
				final, err := wafpb.NewWafSchedulerServiceClient(conn).DetectHTTP(ctx, h)
				if err != nil {
					t.Fatal(err)
				}
				wantCount, wantVerdict, wantMatch := 0, wafpb.Verdict_VERDICT_ALLOW, wafpb.Verdict_VERDICT_ALLOW
				if tc.block {
					wantCount, wantVerdict, wantMatch = 1, wafpb.Verdict_VERDICT_BLOCK, wafpb.Verdict_VERDICT_OBSERVE
				}
				if len(matched.Evidences) != wantCount || len(final.Evidences) != wantCount || matched.Verdict != wantMatch || final.Verdict != wantVerdict {
					t.Errorf("%s @streq %s: match=%v final=%v want_evidence_count=%d match_verdict=%v final_verdict=%v", tc.variable, tc.value, matched, final, wantCount, wantMatch, wantVerdict)
				}
				if tc.block {
					if len(matched.Evidences) == 1 && matched.Evidences[0].Extra["rule_id"] != "918031" {
						t.Errorf("MatchRules lost protocol rule identity: %v", matched)
					}
					if len(final.Evidences) == 1 && final.Evidences[0].Extra["rule_id"] != "918031" {
						t.Errorf("DetectHTTP lost protocol rule identity: %v", final)
					}
				} else {
					assertNoEventEffects(t, rt)
				}
				if bans := rt.Fusion().Bans(); len(bans) != 0 {
					t.Errorf("protocol fixture unexpectedly created bans: %+v", bans)
				}
			})
		}
	}
}
