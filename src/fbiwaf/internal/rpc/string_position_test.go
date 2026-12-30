package rpc

import (
	"context"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	wafpb "fbiwaf/internal/pb"
	"google.golang.org/protobuf/proto"
)

func TestStringPositionContextWire(t *testing.T) {
	// ModSecurity 98f35453fc7e555bf7e2a1ed663e4b908bbada55 contains/begins_with/ends_with use case-sensitive byte positions after target expansion.
	// Binary operands and negative controls travel as ASCII hex before t:hexDecode; controls retain their own semantics.
	contexts, calls, expectedHits, matchEvidences, finalEvidences := 0, 0, 0, 0, 0
	defer func() {
		t.Logf("string position RPC: fixtures=28 contexts=%d mTLS calls=%d expected_hits_per_service=%d MatchRules_evidences=%d DetectHTTP_evidences=%d", contexts, calls, expectedHits, matchEvidences, finalEvidences)
	}()
	for _, fixture := range []struct {
		name, operator, input, target, expanded, transform string
		match, negate                                      bool
	}{
		{"contains_middle", "contains", "preTOKENpost", "TOKEN", "TOKEN", "", true, false},
		{"contains_case_false", "contains", "preTOKENpost", "token", "token", "", false, false},
		{"contains_literal_meta", "contains", "pre.*[x]post", ".*[x]", ".*[x]", "", true, false},
		{"noMatch_control", "noMatch", "preTOKENpost", "absent", "absent", "", false, false},
		{"contains_empty_input", "contains", "", "token", "token", "", false, false},
		{"contains_empty_target", "contains", "token", "", "", "", true, false},
		{"contains_both_empty", "contains", "", "", "", "", true, false},
		{"contains_utf8", "contains", "世界您好", "界您", "界您", "", true, false},
		{"contains_nul", "contains", "410042", "\x00B", "\x00B", ",t:hexDecode", true, false},
		{"contains_nul_not_terminator", "contains", "410042", "AB", "AB", ",t:hexDecode", false, false},
		{"contains_runtime_args_dot", "contains", "pretokenpost", "%{ARGS.needle}", "token", "", true, false},
		{"contains_macro_literal_false", "contains", "%{ARGS:needle}", "%{ARGS:needle}", "token", "", false, false},
		{"begins_prefix", "beginswith", "token-post", "token", "token", "", true, false},
		{"begins_misplaced_false", "beginswith", "pre-token", "token", "token", "", false, false},
		{"begins_case_false", "beginswith", "Token-post", "token", "token", "", false, false},
		{"begins_literal_meta", "beginsWith", ".*[x]post", ".*[x]", ".*[x]", "", true, false},
		{"begins_space_preserved", "beginswith", " token-post", "%{tx.missing} token", " token", "", true, false},
		{"begins_nul", "beginswith", "004142", "\x00A", "\x00A", ",t:hexDecode", true, false},
		{"begins_both_empty", "beginswith", "", "", "", "", true, false},
		{"begins_runtime_args_colon", "beginswith", "token-post", "%{ARGS:needle}", "token", "", true, false},
		{"ends_suffix", "endswith", "pre-token", "token", "token", "", true, false},
		{"ends_misplaced_false", "endswith", "token-post", "token", "token", "", false, false},
		{"ends_case_false", "endswith", "pre-Token", "token", "token", "", false, false},
		{"ends_utf8", "endsWith", "世界您好", "您好", "您好", "", true, false},
		{"ends_empty_target", "endswith", "token", "", "", "", true, false},
		{"ends_runtime_args_dot", "endswith", "pre-token", "%{ARGS.needle}", "token", "", true, false},
		{"negation_true", "contains", "catalog", "token", "token", "", true, true},
		{"negation_false", "endswith", "pre-token", "token", "token", "", false, true},
	} {
		decoded := fixture.input
		if fixture.transform != "" {
			value, err := hex.DecodeString(decoded)
			if err != nil {
				t.Fatal(err)
			}
			decoded = string(value)
		}
		if got := stringPositionOracle(fixture.operator, decoded, fixture.expanded) != fixture.negate; got != fixture.match {
			t.Fatalf("invalid hard candidate oracle %s: got=%t want=%t", fixture.name, got, fixture.match)
		}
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
			body := fmt.Sprintf(`SecRule ARGS:token "%s %s" "id:918200,phase:2,t:none%s,deny,status:403,log,msg:'string position wire fixture',severity:'CRITICAL'"`, op, fixture.target, fixture.transform)
			rt.Engine().Load(map[string]string{"string-position.conf": body})
			if errs := rt.Engine().Stats().Errors; len(errs) != 0 {
				t.Fatal(errs)
			}
			for _, form := range []bool{false, true} {
				candidate := fixture.input
				needle := "token"
				if form && strings.Contains(fixture.target, "needle}") {
					needle = "fresh"
					if fixture.name != "contains_macro_literal_false" {
						candidate = strings.ReplaceAll(candidate, "token", needle)
					}
				}
				beforeMiss, afterMiss := "~before~", "~after~"
				if fixture.negate {
					beforeMiss, afterMiss = fixture.expanded, fixture.expanded
				}
				omitControls := fixture.expanded == "" && !fixture.negate
				if !omitControls && (stringPositionOracle(fixture.operator, beforeMiss, fixture.expanded) != fixture.negate || stringPositionOracle(fixture.operator, afterMiss, fixture.expanded) != fixture.negate) {
					t.Fatal("invalid hard nonmatching control")
				}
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
						if !(omitControls && i != 1) {
							token += "&token=" + url.QueryEscape(tc.value)
						}
						h := &wafpb.HTTPContext{SiteId: "site-a", TraceId: fmt.Sprintf("string-position-%s-%t-%d", fixture.name, form, i), ClientIp: "192.0.2.99", Method: "GET", Uri: "/string-position//wire/%2e?keep=%2f+%20"}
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
								if evidence.Extra["rule_id"] != "918200" {
									t.Errorf("%s string position match lost deny rule identity: %v", result.name, evidence)
								}
							}
						}
						if !proto.Equal(h, original) {
							t.Errorf("RPC calls mutated original HTTP context: got=%v want=%v", h, original)
						}
						if bans := rt.Fusion().Bans(); len(bans) != 0 {
							t.Errorf("string position fixture created IP bans: %+v", bans)
						}
					})
				}
			}
		})
	}
}

// Hard expectations are checked independently with standard-library byte operations.
func stringPositionOracle(operator, input, target string) bool {
	switch strings.ToLower(operator) {
	case "contains":
		return strings.Contains(input, target)
	case "beginswith":
		return strings.HasPrefix(input, target)
	case "endswith":
		return strings.HasSuffix(input, target)
	case "nomatch":
		return false
	default:
		panic("unknown fixture operator: " + operator)
	}
}
