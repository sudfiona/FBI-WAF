package rpc

import (
	"context"
	"encoding/hex"
	"fmt"
	"math"
	"net/url"
	"strings"
	"testing"
	"time"

	wafpb "fbiwaf/internal/pb"
	"google.golang.org/protobuf/proto"
)

func TestContainsWordContextWire(t *testing.T) {
	// ModSecurity 98f35453fc7e555bf7e2a1ed663e4b908bbada55 contains_word.cc: exact bytes, runtime macros, and only ASCII letters reject an adjacent match.
	// Binary operands and negative controls travel as ASCII hex before t:hexDecode; controls retain their own semantics.
	contexts, calls, expectedHits, matchEvidences, finalEvidences := 0, 0, 0, 0, 0
	defer func() {
		t.Logf("containsWord RPC: fixtures=36 contexts=%d mTLS calls=%d expected_hits_per_service=%d MatchRules_evidences=%d DetectHTTP_evidences=%d", contexts, calls, expectedHits, matchEvidences, finalEvidences)
	}()
	for _, fixture := range []struct {
		name, operator, input, target, expanded, transform string
		match, negate, missing                             bool
	}{
		{"exact", "containsWord", "token", "token", "token", "", true, false, false},
		{"punctuation", "containsword", "(token)", "token", "token", "", true, false, false},
		{"case_sensitive", "containsWord", "Token", "token", "token", "", false, false, false},
		{"left_lower_letter", "containsWord", "xtoken", "token", "token", "", false, false, false},
		{"left_upper_letter", "containsWord", "Ztoken", "token", "token", "", false, false, false},
		{"right_lower_letter", "containsWord", "tokenx", "token", "token", "", false, false, false},
		{"right_upper_letter", "containsWord", "tokenZ", "token", "token", "", false, false, false},
		{"both_letters", "containsWord", "xtokenz", "token", "token", "", false, false, false},
		{"digits_are_boundaries", "containsWord", "1token2", "token", "token", "", true, false, false},
		{"underscore_boundaries", "containsWord", "_token_", "token", "token", "", true, false, false},
		{"unicode_boundaries", "containsWord", "界token您", "token", "token", "", true, false, false},
		{"unicode_target", "containsWord", "(界您)", "界您", "界您", "", true, false, false},
		{"unicode_case_exact", "containsWord", "ä", "Ä", "Ä", "", false, false, false},
		{"nul_boundaries", "containsWord", "00746f6b656e00", "token", "token", ",t:hexDecode", true, false, false},
		{"highbyte_boundaries", "containsWord", "ff746f6b656efe", "token", "token", ",t:hexDecode", true, false, false},
		{"nul_inside_literal", "containsWord", "2041004220", "A\x00B", "A\x00B", ",t:hexDecode", true, false, false},
		{"nul_not_discarded", "containsWord", "2041004220", "AB", "AB", ",t:hexDecode", false, false, false},
		{"later_valid_occurrence", "containsWord", "xtoken tokenz (token)", "token", "token", "", true, false, false},
		{"all_occurrences_invalid", "containsWord", "xtoken tokenz", "token", "token", "", false, false, false},
		{"overlap_later_valid", "containsWord", "a.a.a.", "a.a.", "a.a.", "", true, false, false},
		{"literal_regex", "containsWord", "(.*[x])", ".*[x]", ".*[x]", "", true, false, false},
		{"regex_not_interpreted", "containsWord", "xxxx", ".*[x]", ".*[x]", "", false, false, false},
		{"punctuation_target_exact", "containsWord", "://", "://", "://", "", true, false, false},
		{"punctuation_target_letter_reject", "containsWord", "a://", "://", "://", "", false, false, false},
		{"empty_input", "containsWord", "", "token", "token", "", false, false, false},
		{"empty_target", "containsWord", "token", "", "", "", true, false, false},
		{"both_empty", "containsWord", "", "", "", "", true, false, false},
		{"runtime_args_dot", "containsWord", "(token)", "%{ARGS.needle}", "token", "", true, false, false},
		{"runtime_args_colon", "containsWord", "_token_", "%{ARGS:needle}", "token", "", true, false, false},
		{"macro_literal_false", "containsWord", "%{ARGS:needle}", "%{ARGS:needle}", "token", "", false, false, false},
		{"missing_macro_empty", "containsWord", "anything", "%{tx.missing}", "", "", true, false, false},
		{"negation_true", "containsWord", "xtoken", "token", "token", "", true, true, false},
		{"negation_false", "containsWord", "_token_", "token", "token", "", false, true, false},
		{"negation_empty_target", "containsWord", "token", "", "", "", false, true, false},
		{"missing_variable", "containsWord", "token", "token", "token", "", false, false, true},
		{"missing_variable_negated", "containsWord", "token", "token", "token", "", false, true, true},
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
			body := fmt.Sprintf(`SecRule ARGS:token "%s %s" "id:918240,phase:2,t:none%s,deny,status:403,log,msg:'containsWord wire fixture',severity:'CRITICAL'"`, op, fixture.target, fixture.transform)
			rt.Engine().Load(map[string]string{"contains-word.conf": body})
			if errs := rt.Engine().Stats().Errors; len(errs) != 0 {
				t.Fatal(errs)
			}
			for _, form := range []bool{false, true} {
				candidate := fixture.input
				needle := "token"
				if form && strings.Contains(fixture.target, "needle}") {
					needle = "fresh"
					if fixture.name != "macro_literal_false" {
						candidate = strings.ReplaceAll(candidate, "token", needle)
					}
				}
				beforeMiss, afterMiss := "A"+fixture.expanded+"z", "z"+fixture.expanded+"A"
				if fixture.negate {
					beforeMiss, afterMiss = fixture.expanded, fixture.expanded
				}
				omitControls := fixture.expanded == "" && !fixture.negate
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
						h := &wafpb.HTTPContext{SiteId: "site-a", TraceId: fmt.Sprintf("contains-word-%s-%t-%d", fixture.name, form, i), ClientIp: "192.0.2.99", Method: "GET", Uri: "/contains-word//wire/%2e?keep=%2f+%20"}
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
								if evidence.Extra["rule_id"] != "918240" || evidence.Confidence != .92 || evidence.Source != wafpb.ModuleSource_MODULE_RULE_ENGINE {
									t.Errorf("%s containsWord match lost deny rule identity: %v", result.name, evidence)
								}
							}
						}
						if !proto.Equal(h, original) {
							t.Errorf("RPC calls mutated original HTTP context: got=%v want=%v", h, original)
						}
						if bans := rt.Fusion().Bans(); len(bans) != 0 {
							t.Errorf("containsWord fixture created IP bans: %+v", bans)
						}
					})
				}
			}
		})
	}
}
