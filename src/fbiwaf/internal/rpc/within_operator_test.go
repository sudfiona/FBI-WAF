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

func TestWithinOperatorContextWire(t *testing.T) {
	// ModSecurity 98f35453fc7e555bf7e2a1ed663e4b908bbada55 within.cc uses exact byte substrings after target expansion.
	// Binary operands and negative controls travel as ASCII hex before t:hexDecode; controls retain their own semantics.
	contexts, calls, expectedHits, matchEvidences, finalEvidences := 0, 0, 0, 0, 0
	defer func() {
		t.Logf("within RPC: fixtures=26 contexts=%d mTLS calls=%d expected_hits_per_service=%d MatchRules_evidences=%d DetectHTTP_evidences=%d", contexts, calls, expectedHits, matchEvidences, finalEvidences)
	}()
	for _, fixture := range []struct {
		name, operator, input, target, transform string
		match                                    bool
	}{
		{"full_target", "within", "TRACE CONNECT", "TRACE CONNECT", "", true},
		{"internal_substring", "within", "RAC", "TRACE CONNECT", "", true},
		{"cross_space_substring", "within", "E CON", "TRACE CONNECT", "", true},
		{"case_sensitive_false", "within", "trace", "TRACE CONNECT", "", false},
		{"leading_input_space_not_trimmed", "within", " TRACE", "TRACE", "", false},
		{"trailing_input_space_not_trimmed", "within", "TRACE ", "TRACE", "", false},
		{"target_spaces_preserved", "within", " TRACE ", "%{tx.missing} TRACE %{tx.missing}", "", true},
		{"empty_input_nonempty_target", "within", "", "TRACE CONNECT", "", true},
		{"empty_input_empty_target", "within", "", "", "", true},
		{"nonempty_input_empty_target", "within", "TRACE", "", "", false},
		{"unicode_substring", "within", "界您", "世界您好", "", true},
		{"unicode_not_normalized", "within", "e\u0301", "café", "", false},
		{"nbsp_substring", "within", "\u00a0", "A\u00a0B", "", true},
		{"nbsp_not_ascii_space", "within", " ", "A\u00a0B", "", false},
		{"nul_substring", "within", "00", "A\x00B", ",t:hexDecode", true},
		{"nul_not_terminator", "within", "410042", "A", ",t:hexDecode", false},
		{"high_byte_substring", "within", "ff", "A\xffB", ",t:hexDecode", true},
		{"high_byte_not_discarded", "within", "41ff42", "AB", ",t:hexDecode", false},
		{"runtime_method_substring", "within", "ET", "%{REQUEST_METHOD}", "", true},
		{"runtime_macro_literal_false_positive", "within", "%{REQUEST_METHOD}", "%{REQUEST_METHOD}", "", false},
		{"missing_macro_empty_target", "within", "", "%{tx.missing}", "", true},
		{"missing_macro_literal_false_positive", "within", "%{TX:missing}", "%{TX:missing}", "", false},
		{"contains_explicit_lowercase_control", "contains", "prefixTOKENsuffix", "token", ",t:lowercase", true},
		{"contains_direction_control", "contains", "TOK", "prefixTOKsuffix", "", false},
		{"streq_substring_control", "streq", "RAC", "TRACE", "", false},
		{"streq_exact_control", "streq", "TRACE", "TRACE", "", true},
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
			body := fmt.Sprintf(`SecRule ARGS:token "@%s %s" "id:918180,phase:2,t:none%s,deny,status:403,log,msg:'within operator wire fixture',severity:'CRITICAL'"`, fixture.operator, fixture.target, fixture.transform)
			rt.Engine().Load(map[string]string{"within-operator.conf": body})
			if errs := rt.Engine().Stats().Errors; len(errs) != 0 {
				t.Fatal(errs)
			}
			for _, form := range []bool{false, true} {
				candidate := fixture.input
				if form && fixture.name == "runtime_method_substring" {
					candidate = "OS" // POST replaces GET in the expanded target.
				}
				beforeMiss, afterMiss := "~not~", "~after~"
				if strings.Contains(fixture.target, beforeMiss) || strings.Contains(fixture.target, afterMiss) {
					t.Fatal("negative fixture occurs in target")
				}
				if fixture.transform == ",t:hexDecode" {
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
						h := &wafpb.HTTPContext{SiteId: "site-a", TraceId: fmt.Sprintf("within-operator-%s-%t-%d", fixture.name, form, i), ClientIp: "192.0.2.99", Method: "GET", Uri: "/within-operator//wire/%2e?keep=%2f+%20"}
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
								if evidence.Extra["rule_id"] != "918180" {
									t.Errorf("%s within match lost deny rule identity: %v", result.name, evidence)
								}
							}
						}
						if !proto.Equal(h, original) {
							t.Errorf("RPC calls mutated original HTTP context: got=%v want=%v", h, original)
						}
						if bans := rt.Fusion().Bans(); len(bans) != 0 {
							t.Errorf("within fixture created IP bans: %+v", bans)
						}
					})
				}
			}
		})
	}
}
