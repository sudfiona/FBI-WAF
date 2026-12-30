package rpc

import (
	"context"
	"encoding/hex"
	"fmt"
	"math"
	"net/url"
	"testing"
	"time"

	wafpb "fbiwaf/internal/pb"
	"google.golang.org/protobuf/proto"
)

func TestNoMatchOperatorContextWire(t *testing.T) {
	// ModSecurity 98f35453fc7e555bf7e2a1ed663e4b908bbada55 no_match.cc always returns false.
	// Literal-present parameters expose the former fallback; negation applies only to existing candidates.
	contexts, calls, expectedHits, matchEvidences, finalEvidences := 0, 0, 0, 0, 0
	defer func() {
		t.Logf("nomatch RPC: fixtures=10 contexts=%d mTLS calls=%d expected_hits_per_service=%d MatchRules_evidences=%d DetectHTTP_evidences=%d", contexts, calls, expectedHits, matchEvidences, finalEvidences)
	}()
	for _, fixture := range []struct {
		name, operator, input, target, expanded, transform string
		match, negate, missing                             bool
	}{
		{"no_parameter", "noMatch", "anything", "", "", "", false, false, false},
		{"literal_parameter_ignored", "noMatch", "pretokenpost", "token", "token", "", false, false, false},
		{"empty_candidate", "noMatch", "", "", "", "", false, false, false},
		{"empty_candidate_literal", "noMatch", "", "token", "token", "", false, false, false},
		{"negated_literal_present", "noMatch", "pretokenpost", "token", "token", "", true, true, false},
		{"negated_empty", "noMatch", "", "", "", "", true, true, false},
		{"missing_candidate_negated", "noMatch", "token", "token", "token", "", false, true, true},
		{"uppercase_operator", "NOMATCH", "token", "token", "token", "", false, false, false},
		{"target_macro_ignored", "noMatch", "%{ARGS:needle}", "%{ARGS:needle}", "token", "", false, false, false},
		{"binary_capture_ignored", "noMatch", "ff410042fe", "A\x00B", "A\x00B", ",t:hexDecode,capture", false, false, false},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			rt, conn := eventWireClient(t, false)
			cfg := *rt.Config()
			cfg.Sites = append(cfg.Sites[:0:0], cfg.Sites...)
			p := rt.FusionPolicy("site-a")
			p.EnableSemantic, p.AutoBanTTLSec = false, 0
			cfg.Sites[0].Fusion = &p
			if err := rt.ReloadChecked(&cfg); err != nil {
				t.Fatal(err)
			}
			op := "@" + fixture.operator
			if fixture.negate {
				op = "!" + op
			}
			body := fmt.Sprintf(`SecRule ARGS:token "%s %s" "id:918270,phase:2,t:none%s,deny,status:403,log,msg:'nomatch wire fixture',severity:'CRITICAL'"`, op, fixture.target, fixture.transform)
			rt.Engine().Load(map[string]string{"nomatch.conf": body})
			if errs := rt.Engine().Stats().Errors; len(errs) != 0 {
				t.Fatal(errs)
			}
			for _, form := range []bool{false, true} {
				candidate := fixture.input
				needle := "token"
				beforeMiss, afterMiss := "~before~", "~after~"
				if fixture.negate {
					beforeMiss, afterMiss = fixture.expanded, fixture.expanded
				}
				omitControls := fixture.negate
				if fixture.transform != "" {
					beforeMiss = hex.EncodeToString([]byte(beforeMiss))
					afterMiss = hex.EncodeToString([]byte(afterMiss))
				}
				for i, tc := range []struct {
					name, value string
					block       bool
				}{
					{"near_miss", beforeMiss, false}, {"candidate", candidate, fixture.match}, {"after_hit_near_miss", afterMiss, false},
				} {
					t.Run(fmt.Sprintf("form_%t/%s", form, tc.name), func(t *testing.T) {
						ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
						defer cancel()
						// The candidate in other must never match the isolated token rule.
						token := "other=" + url.QueryEscape(candidate) + "&needle=" + url.QueryEscape(needle)
						if !(omitControls && i != 1) && !(fixture.missing && i == 1) {
							token += "&token=" + url.QueryEscape(tc.value)
						}
						h := &wafpb.HTTPContext{SiteId: "site-a", TraceId: fmt.Sprintf("nomatch-%s-%t-%d", fixture.name, form, i), ClientIp: "192.0.2.99", Method: "GET", Uri: "/nomatch//wire/%2e?keep=%2f+%20"}
						if form {
							h.Method = "POST"
							h.Headers = map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
							h.RawBody = []byte(token + "&keep=%2f+%20")
						} else {
							h.Uri += "&" + token
						}
						original := proto.Clone(h)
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
						wantCount, wantMatch, wantFinal := 0, wafpb.Verdict_VERDICT_ALLOW, wafpb.Verdict_VERDICT_ALLOW
						if tc.block {
							expectedHits++
							wantCount, wantMatch, wantFinal = 1, wafpb.Verdict_VERDICT_OBSERVE, wafpb.Verdict_VERDICT_BLOCK
						}
						if len(matched.Evidences) != wantCount || matched.Verdict != wantMatch {
							t.Errorf("value=%q MatchRules: evidences=%d want=%d verdict=%v want=%v", tc.value, len(matched.Evidences), wantCount, matched.Verdict, wantMatch)
						}
						if len(final.Evidences) != wantCount || final.Verdict != wantFinal {
							t.Errorf("value=%q DetectHTTP: evidences=%d want=%d verdict=%v want=%v", tc.value, len(final.Evidences), wantCount, final.Verdict, wantFinal)
						}

						wantScore := 0.0
						if tc.block {
							wantScore = .23
						}
						if math.Abs(final.Score-wantScore) > 1e-12 || final.BlockTtlSec != 0 {
							t.Errorf("single-score or ban TTL changed: score=%g want=%g TTL=%d", final.Score, wantScore, final.BlockTtlSec)
						}
						if matched.TraceId != h.TraceId || final.TraceId != h.TraceId || final.SiteId != h.SiteId {
							t.Errorf("RPC response lost request identity: matched=%v final=%v", matched, final)
						}

						for _, result := range []struct {
							name      string
							evidences []*wafpb.Evidence
						}{{"MatchRules", matched.Evidences}, {"DetectHTTP", final.Evidences}} {
							for _, evidence := range result.evidences {
								if evidence.Extra["rule_id"] != "918270" || evidence.Confidence != .92 || evidence.Source != wafpb.ModuleSource_MODULE_RULE_ENGINE {
									t.Errorf("%s nomatch match lost deny rule identity: %v", result.name, evidence)
								}
							}
						}
						if !proto.Equal(h, original) {
							t.Errorf("RPC calls mutated original HTTP context: got=%v want=%v", h, original)
						}
						if bans := rt.Fusion().Bans(); len(bans) != 0 {
							t.Errorf("nomatch fixture created IP bans: %+v", bans)
						}
					})
				}
			}
		})
	}
}
