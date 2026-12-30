package rpc

import (
	"context"
	"fmt"
	"net/url"
	"testing"
	"time"

	wafpb "fbiwaf/internal/pb"
	"google.golang.org/protobuf/proto"
)

func TestStreqOperatorContextWire(t *testing.T) {
	// Literal expectations pin streq byte equality separately from eq integers.
	// Binary values originate as safe ASCII hex on the wire, then t:hexDecode.
	contexts, calls, expectedHits, matchEvidences, finalEvidences := 0, 0, 0, 0, 0
	defer func() {
		t.Logf("streq RPC: fixtures=18 contexts=%d mTLS calls=%d expected_hits_per_service=%d MatchRules_evidences=%d DetectHTTP_evidences=%d", contexts, calls, expectedHits, matchEvidences, finalEvidences)
	}()
	for _, fixture := range []struct {
		name, operator, input, target, transform string
		match                                    bool
	}{
		{"exact", "streq", "token-41", "token-41", "", true},
		{"leading_zero", "streq", "000041", "41", "", false},
		{"decimal", "streq", "41.0", "41", "", false},
		{"exponent", "streq", "4.1e1", "41", "", false},
		{"plus_sign", "streq", "+41", "41", "", false},
		{"whitespace", "streq", " 41 ", "41", "", false},
		{"float64_adjacent_integer", "streq", "9007199254740993", "9007199254740992", "", false},
		{"infinity_spelling", "streq", "+Inf", "Inf", "", false},
		{"case_sensitive", "streq", "Token", "token", "", false},
		{"unicode_not_normalized", "streq", "e\u0301", "é", "", false},
		{"nul_exact", "streq", "410042", "A\x00B", ",t:hexDecode", true},
		{"nul_not_terminator", "streq", "410042", "A", ",t:hexDecode", false},
		{"high_byte_not_discarded", "streq", "41ff42", "AB", ",t:hexDecode", false},
		{"runtime_method_target", "streq", "GET", "%{REQUEST_METHOD}", "", true},
		{"missing_macro_empty", "streq", "", "%{tx.missing}", "", true},
		{"missing_macro_literal_collision", "streq", "%{TX:missing}", "%{TX:missing}", "", false},
		{"eq_numeric_control", "eq", "000041", "41", "", true},
		{"eq_int32_overflow_control", "eq", "9007199254740993", "9007199254740992", "", true},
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
			body := fmt.Sprintf(`SecRule ARGS:token "@%s %s" "id:918150,phase:2,t:none%s,deny,status:403,log,msg:'streq operator wire fixture',severity:'CRITICAL'"`, fixture.operator, fixture.target, fixture.transform)
			rt.Engine().Load(map[string]string{"streq-operator.conf": body})
			if errs := rt.Engine().Stats().Errors; len(errs) != 0 {
				t.Fatal(errs)
			}
			for _, form := range []bool{false, true} {
				candidate := fixture.input
				if form && fixture.name == "runtime_method_target" {
					candidate = "POST"
				}
				prefix, suffix := "not-", "-not"
				if fixture.transform != "" {
					prefix, suffix = "6666", "6666"
				}
				beforeValue, afterValue := prefix+candidate, candidate+suffix
				if fixture.operator == "eq" {
					// Both old targets differ from 1/2 under integer-prefix conversion.
					beforeValue, afterValue = "1", "2"
				}
				for i, tc := range []struct {
					name, value string
					block       bool
				}{
					{"near_miss", beforeValue, false}, {"candidate", candidate, fixture.match}, {"after_hit_near_miss", afterValue, false},
				} {
					t.Run(fmt.Sprintf("form_%t/%s", form, tc.name), func(t *testing.T) {
						ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
						defer cancel()
						// The candidate in other must never match the isolated token rule.
						token := "token=" + url.QueryEscape(tc.value) + "&other=" + url.QueryEscape(candidate)
						h := &wafpb.HTTPContext{SiteId: "site-a", TraceId: fmt.Sprintf("streq-operator-%s-%t-%d", fixture.name, form, i), ClientIp: "192.0.2.99", Method: "GET", Uri: "/streq-operator//wire/%2e?keep=%2f+%20"}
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
						for _, result := range []struct {
							name      string
							evidences []*wafpb.Evidence
						}{{"MatchRules", matched.Evidences}, {"DetectHTTP", final.Evidences}} {
							for _, evidence := range result.evidences {
								if evidence.Extra["rule_id"] != "918150" {
									t.Errorf("%s streq match lost deny rule identity: %v", result.name, evidence)
								}
							}
						}
						if !proto.Equal(h, original) {
							t.Errorf("RPC calls mutated original HTTP context: got=%v want=%v", h, original)
						}
						if bans := rt.Fusion().Bans(); len(bans) != 0 {
							t.Errorf("streq fixture created IP bans: %+v", bans)
						}
					})
				}
			}
		})
	}
}
