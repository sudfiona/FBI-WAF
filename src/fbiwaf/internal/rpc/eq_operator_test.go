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

func TestEqOperatorContextWire(t *testing.T) {
	// Literal expectations pin std::stoi decimal-prefix and int32 semantics.
	// Binary values originate as safe ASCII hex on the wire, then t:hexDecode.
	contexts, calls, expectedHits, matchEvidences, finalEvidences := 0, 0, 0, 0, 0
	defer func() {
		t.Logf("eq RPC: fixtures=24 contexts=%d mTLS calls=%d expected_hits_per_service=%d MatchRules_evidences=%d DetectHTTP_evidences=%d", contexts, calls, expectedHits, matchEvidences, finalEvidences)
	}()
	for _, fixture := range []struct {
		name, operator, input, target, transform string
		match                                    bool
	}{
		{"exact_integer", "eq", "000041", "41", "", true},
		{"distinct_integers", "eq", "41", "42", "", false},
		{"signed_zero", "eq", "+0", "-0", "", true},
		{"ascii_whitespace_signed_prefix", "eq", "090a0b0c0d202d3030303431737566666978", "-41", ",t:hexDecode", true},
		{"decimal_truncates", "eq", "41.99", "41", "", true},
		{"exponent_decimal_prefix", "eq", "4.1e1", "4", "", true},
		{"numeric_suffix", "eq", "41tail", "41", "", true},
		{"invalid_zero", "eq", "word", "0", "", true},
		{"empty_zero", "eq", "", "0", "", true},
		{"infinity_zero", "eq", "+Inf", "0", "", true},
		{"nan_zero", "eq", "NaN", "0", "", true},
		{"positive_int32_overflow_zero", "eq", "2147483648", "0", "", true},
		{"negative_int32_overflow_zero", "eq", "-2147483649", "0", "", true},
		{"huge_integer_zero", "eq", "999999999999999999999999999999999999999999999999", "0", "", true},
		{"non_ascii_whitespace_zero", "eq", "\u00a041", "0", "", true},
		{"nul_terminates_prefix", "eq", "3431006a756e6b", "41", ",t:hexDecode", true},
		{"runtime_method_nonnumeric_zero", "eq", "0", "%{REQUEST_METHOD}", "", true},
		{"missing_macro_numeric_prefix", "eq", "41", "%{tx.missing}41", "", true},
		{"missing_macro_zero", "eq", "0", "%{tx.missing}", "", true},
		{"hex_spelling_decimal_zero", "eq", "0x29", "0", "", true},
		{"int32_max_exact", "eq", "2147483647", "2147483647", "", true},
		{"int32_min_exact", "eq", "-2147483648", "-2147483648", "", true},
		{"streq_exact_control", "streq", "41", "041", "", false},
		{"gt_integer_prefix_control", "gt", "41.9", "41.5", "", false},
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
			body := fmt.Sprintf(`SecRule ARGS:token "@%s %s" "id:918160,phase:2,t:none%s,deny,status:403,log,msg:'eq operator wire fixture',severity:'CRITICAL'"`, fixture.operator, fixture.target, fixture.transform)
			rt.Engine().Load(map[string]string{"eq-operator.conf": body})
			if errs := rt.Engine().Stats().Errors; len(errs) != 0 {
				t.Fatal(errs)
			}
			for _, form := range []bool{false, true} {
				candidate := fixture.input
				// Invalid eq operands become zero, so use explicit unequal integer negatives.
				beforeMiss, afterMiss := "1", "2"
				if fixture.transform != "" {
					beforeMiss, afterMiss = "31", "32" // ASCII hex for 1 and 2.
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
						token := "token=" + url.QueryEscape(tc.value) + "&other=" + url.QueryEscape(candidate)
						h := &wafpb.HTTPContext{SiteId: "site-a", TraceId: fmt.Sprintf("eq-operator-%s-%t-%d", fixture.name, form, i), ClientIp: "192.0.2.99", Method: "GET", Uri: "/eq-operator//wire/%2e?keep=%2f+%20"}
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
								if evidence.Extra["rule_id"] != "918160" {
									t.Errorf("%s eq match lost deny rule identity: %v", result.name, evidence)
								}
							}
						}
						if !proto.Equal(h, original) {
							t.Errorf("RPC calls mutated original HTTP context: got=%v want=%v", h, original)
						}
						if bans := rt.Fusion().Bans(); len(bans) != 0 {
							t.Errorf("eq fixture created IP bans: %+v", bans)
						}
					})
				}
			}
		})
	}
}
