package rpc

import (
	"context"
	"encoding/hex"
	"fmt"
	"net/url"
	"testing"
	"time"

	wafpb "fbiwaf/internal/pb"
	"google.golang.org/protobuf/proto"
)

func TestOrderedOperatorContextWire(t *testing.T) {
	// Ordered comparisons use signed int64 decimal prefixes; overflow saturates by product policy.
	// Binary operands travel as ASCII hex before t:hexDecode; eq retains signed int32 semantics.
	contexts, calls, expectedHits, matchEvidences, finalEvidences := 0, 0, 0, 0, 0
	defer func() {
		t.Logf("ordered RPC: fixtures=28 contexts=%d mTLS calls=%d expected_hits_per_service=%d MatchRules_evidences=%d DetectHTTP_evidences=%d", contexts, calls, expectedHits, matchEvidences, finalEvidences)
	}()
	for _, fixture := range []struct {
		name, operator, input, target, transform, miss1, miss2 string
		match                                                  bool
	}{
		{"lt_integer", "lt", "41", "42", "", "42", "43", true},
		{"lt_equal_strict_false", "lt", "41", "41", "", "42", "43", false},
		{"le_equal_inclusive_true", "le", "41", "41", "", "42", "43", true},
		{"le_above_false", "le", "42", "41", "", "43", "44", false},
		{"gt_integer", "gt", "42", "41", "", "41", "40", true},
		{"gt_equal_strict_false", "gt", "41", "41", "", "40", "39", false},
		{"ge_equal_inclusive_true", "ge", "41", "41", "", "40", "39", true},
		{"ge_below_false", "ge", "40", "41", "", "39", "38", false},
		{"decimal_gt_integer_false", "gt", "41.9", "41", "", "40", "39", false},
		{"decimal_le_integer_true", "le", "41.9", "41", "", "42", "43", true},
		{"exponent_decimal_prefix", "lt", "4e2", "5", "", "5", "6", true},
		{"numeric_suffix", "ge", "41tail", "41", "", "40", "39", true},
		{"invalid_zero", "le", "word", "0", "", "1", "2", true},
		{"non_ascii_whitespace_zero", "lt", "\u00a041", "1", "", "1", "2", true},
		{"ascii_whitespace_signed_prefix", "lt", "090a0b0c0d202d3030303431737566666978", "-40", ",t:hexDecode", "-40", "-39", true},
		{"nul_terminates_prefix", "ge", "3431006a756e6b", "41", ",t:hexDecode", "40", "39", true},
		{"int64_max_exact", "ge", "9223372036854775807", "9223372036854775807", "", "9223372036854775806", "9223372036854775805", true},
		{"int64_min_exact", "le", "-9223372036854775808", "-9223372036854775808", "", "-9223372036854775807", "-9223372036854775806", true},
		{"above_float_exact_precision", "gt", "9007199254740993", "9007199254740992", "", "9007199254740992", "9007199254740991", true},
		{"positive_overflow_saturates", "gt", "999999999999999999999999999999999999999999", "9223372036854775807", "", "9223372036854775807", "9223372036854775806", false},
		{"negative_overflow_saturates", "lt", "-999999999999999999999999999999999999999999", "-9223372036854775808", "", "-9223372036854775808", "-9223372036854775807", false},
		{"runtime_method_nonnumeric_zero", "le", "0", "%{REQUEST_METHOD}", "", "1", "2", true},
		{"missing_macro_zero", "ge", "0", "%{tx.missing}", "", "-1", "-2", true},
		{"target_decimal_prefix", "ge", "41", "%{tx.missing}41tail", "", "40", "39", true},
		{"target_positive_overflow_saturates", "ge", "9223372036854775807", "999999999999999999999999999999999999999999", "", "9223372036854775806", "9223372036854775805", true},
		{"target_negative_overflow_saturates", "le", "-9223372036854775808", "-999999999999999999999999999999999999999999", "", "-9223372036854775807", "-9223372036854775806", true},
		{"eq_int32_overflow_control", "eq", "2147483648", "0", "", "1", "2", true},
		{"streq_exact_control", "streq", "41", "041", "", "40", "39", false},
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
			body := fmt.Sprintf(`SecRule ARGS:token "@%s %s" "id:918170,phase:2,t:none%s,deny,status:403,log,msg:'ordered operator wire fixture',severity:'CRITICAL'"`, fixture.operator, fixture.target, fixture.transform)
			rt.Engine().Load(map[string]string{"ordered-operator.conf": body})
			if errs := rt.Engine().Stats().Errors; len(errs) != 0 {
				t.Fatal(errs)
			}
			for _, form := range []bool{false, true} {
				candidate := fixture.input
				beforeMiss, afterMiss := fixture.miss1, fixture.miss2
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
						token := "token=" + url.QueryEscape(tc.value) + "&other=" + url.QueryEscape(candidate)
						h := &wafpb.HTTPContext{SiteId: "site-a", TraceId: fmt.Sprintf("ordered-operator-%s-%t-%d", fixture.name, form, i), ClientIp: "192.0.2.99", Method: "GET", Uri: "/ordered-operator//wire/%2e?keep=%2f+%20"}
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
								if evidence.Extra["rule_id"] != "918170" {
									t.Errorf("%s ordered match lost deny rule identity: %v", result.name, evidence)
								}
							}
						}
						if !proto.Equal(h, original) {
							t.Errorf("RPC calls mutated original HTTP context: got=%v want=%v", h, original)
						}
						if bans := rt.Fusion().Bans(); len(bans) != 0 {
							t.Errorf("ordered fixture created IP bans: %+v", bans)
						}
					})
				}
			}
		})
	}
}
