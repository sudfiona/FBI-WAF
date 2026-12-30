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

func TestPMOperatorContextWire(t *testing.T) {
	// ModSecurity 98f35453fc7e555bf7e2a1ed663e4b908bbada55 pm.cc/acmp.cc: ASCII-insensitive literal substrings; parse_pm_content decodes before ASCII6 tokenization.
	// Binary operands and negative controls travel as ASCII hex before t:hexDecode; controls retain their own semantics.
	contexts, calls, expectedHits, matchEvidences, finalEvidences := 0, 0, 0, 0, 0
	defer func() {
		t.Logf("pm RPC: fixtures=28 contexts=%d mTLS calls=%d expected_hits_per_service=%d MatchRules_evidences=%d DetectHTTP_evidences=%d", contexts, calls, expectedHits, matchEvidences, finalEvidences)
	}()
	for _, fixture := range []struct {
		name, operator, input, target, transform string
		match                                    bool
	}{
		{"middle_substring", "pm", "prefixTOKENsuffix", "TOKEN", "", true},
		{"ascii_case_fold", "pm", "preToKeNpost", "token", "", true},
		{"punctuation_no_word_boundary", "pm", "pre://post", "://", "", true},
		{"star_is_literal", "pm", "prea*bpost", "a*b", "", true},
		{"star_not_wildcard", "pm", "ab", "a*b", "", false},
		{"question_is_literal", "pm", "prea?bpost", "a?b", "", true},
		{"question_not_wildcard", "pm", "acb", "a?b", "", false},
		{"leading_bang_is_literal", "pm", "pre!tokenpost", "!token", "", true},
		{"empty_list", "pm", "token", "", "", false},
		{"ascii_whitespace_only_list", "pm", "token", "|20090a0b0c0d|", "", false},
		{"ascii_six_separators", "pm", "preBETAsuffix", "alpha|20090a0b0c0d|beta", "", true},
		{"nbsp_not_separator", "pm", "beta", "alpha\u00a0beta", "", false},
		{"utf8_literal", "pm", "世界您好", "界您", "", true},
		{"unicode_case_not_folded", "pm", "ä", "Ä", "", false},
		{"runtime_macro_is_literal", "pm", "pre%{REQUEST_METHOD}post", "%{REQUEST_METHOD}", "", true},
		{"runtime_macro_not_expanded", "pm", "GET", "%{REQUEST_METHOD}", "", false},
		{"hex_ascii_phrase", "pm", "preTOKENpost", "|544f4b454e|", "", true},
		{"odd_hex_tail_ignored", "pm", "preZpost", "|5a4|", "", true},
		{"invalid_hex_falls_back_literal", "pm", "pre|zz|post", "|zz|", "", true},
		{"unsupported_escape_falls_back_literal", "pm", `prea\qbpost`, `a\qb`, "", true},
		{"escaped_colon_semicolon", "pm", "prea:b;cpost", `a\:b\;c`, "", true},
		{"escaped_backslash", "pm", `prea\bpost`, `a\\b`, "", true},
		{"nul_literal", "pm", "410042", "|00|", ",t:hexDecode", true},
		{"nul_not_discarded", "pm", "410042", "AB", ",t:hexDecode", false},
		{"high_byte_literal", "pm", "41ff42", "|ff|", ",t:hexDecode", true},
		{"escaped_quote", "pm", `prea"bpost`, `a\"b`, "", true},
		{"contains_case_control", "contains", "preTOKENpost", "token", "", false},
		{"streq_exact_control", "streq", "TOKEN", "TOKEN", "", true},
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
			body := fmt.Sprintf(`SecRule ARGS:token "@%s %s" "id:918220,phase:2,t:none%s,deny,status:403,log,msg:'pm operator wire fixture',severity:'CRITICAL'"`, fixture.operator, fixture.target, fixture.transform)
			rt.Engine().Load(map[string]string{"pm-operator.conf": body})
			if errs := rt.Engine().Stats().Errors; len(errs) != 0 {
				t.Fatal(errs)
			}
			for _, form := range []bool{false, true} {
				candidate := fixture.input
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
						h := &wafpb.HTTPContext{SiteId: "site-a", TraceId: fmt.Sprintf("pm-operator-%s-%t-%d", fixture.name, form, i), ClientIp: "192.0.2.99", Method: "GET", Uri: "/pm-operator//wire/%2e?keep=%2f+%20"}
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
								if evidence.Extra["rule_id"] != "918220" {
									t.Errorf("%s pm match lost deny rule identity: %v", result.name, evidence)
								}
							}
						}
						if !proto.Equal(h, original) {
							t.Errorf("RPC calls mutated original HTTP context: got=%v want=%v", h, original)
						}
						if bans := rt.Fusion().Bans(); len(bans) != 0 {
							t.Errorf("pm fixture created IP bans: %+v", bans)
						}
					})
				}
			}
		})
	}
}
