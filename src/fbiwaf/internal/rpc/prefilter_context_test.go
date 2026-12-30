package rpc

import (
	"context"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"testing"
	"time"

	wafpb "fbiwaf/internal/pb"
	"google.golang.org/protobuf/proto"
)

func TestPrefilterContextWire(t *testing.T) {
	// A bounded fixed RE2 corpus: both the candidate and the surrounding
	// nonmatching controls have literal expected results checked by regexp.
	contexts, calls, expectedHits, matchEvidences, finalEvidences := 0, 0, 0, 0, 0
	defer func() {
		t.Logf("prefilter RPC: fixtures=28 contexts=%d mTLS calls=%d expected_hits_per_service=%d MatchRules_evidences=%d DetectHTTP_evidences=%d", contexts, calls, expectedHits, matchEvidences, finalEvidences)
	}()
	for _, fixture := range []struct {
		name, pattern, input, miss1, miss2, transform string
		match, negate, capture                        bool
	}{
		{"long_s", `(?i)select`, "ſelect", "catalog", "selecX", "", true, false, false},
		{"kelvin", `(?i)track`, "tracK", "trace", "catalog", "", true, false, false},
		{"combined_flags", `(?is)SELECT`, "select", "catalog", "SELXCT", "", true, false, false},
		{"scoped_flags", `(?i:SELECT)`, "select", "catalog", "SELXCT", "", true, false, false},
		{"mid_flags_mixed", `abc(?i)DEF`, "abcDEF", "ABCDEF", "abcDEX", "", true, false, false},
		{"mid_flags_lower", `abc(?i)DEF`, "abcdef", "ABCdef", "abcdeg", "", true, false, false},
		{"disable_flags", `(?i)abc(?-i)DEF`, "aBcDEF", "abcdeF", "ABCDEx", "", true, false, false},
		{"disable_flags_false", `(?i)abc(?-i)DEF`, "abcdef", "abcdeF", "ABCDEx", "", false, false, false},
		{"nested_flags", `(?i:ab(?-i:CD)ef)`, "AbCDeF", "AbcDeF", "AbCDeg", "", true, false, false},
		{"class_kelvin", `(?i)trac[k]`, "tracK", "trace", "tracl", "", true, false, false},
		{"class_long_s", `(?i)[s]elect`, "ſelect", "catalog", "xelect", "", true, false, false},
		{"optional_class", `ab[k]?cd`, "abcd", "abce", "abkce", "", true, false, false},
		{"star_class", `ab[s]*cd`, "abcd", "abce", "absce", "", true, false, false},
		{"zero_repeat_class", `ab[k]{0,2}cd`, "abcd", "abce", "abkkkcd", "", true, false, false},
		{"unicode_optional", `ab界?cd`, "abcd", "abce", "ab界ce", "", true, false, false},
		{"unicode_optional_present", `ab界?cd`, "ab界cd", "abce", "ab界界cd", "", true, false, false},
		{"hex_escape", `\x41bc`, "Abc", "Xbc", "Abe", "", true, false, false},
		{"octal_escape", `\141bc`, "abc", "Xbc", "abe", "", true, false, false},
		{"quoted_metacharacters", `\Q.*\E`, ".*", "catalog", ".x", "", true, false, false},
		{"quoted_alternation", `\Qab|cd\E`, "ab|cd", "ab", "cd", "", true, false, false},
		{"hex_class", `[\x41]bc`, "Abc", "Xbc", "Abe", "", true, false, false},
		{"binary_via_hex", `\x00abc`, "00616263", "Xabc", "abc", ",t:hexDecode", true, false, false},
		{"ascii_exact", `^select$`, "select", "SELECT", "selectx", "", true, false, false},
		{"ascii_case_false", `^SELECT$`, "select", "catalog", "SELECTx", "", false, false, false},
		{"ascii_fold", `(?i)^select$`, "SeLeCt", "catalog", "selectx", "", true, false, false},
		{"negation_true", `^select$`, "catalog", "select", "select", "", true, true, false},
		{"negation_false", `^select$`, "select", "select", "select", "", false, true, false},
		{"capture_fold", `(?i)^(select)$`, "ſelect", "catalog", "selectx", "", true, false, true},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			re := regexp.MustCompile(fixture.pattern)
			candidate := fixture.input
			if fixture.transform != "" {
				decoded, err := hex.DecodeString(candidate)
				if err != nil {
					t.Fatal(err)
				}
				candidate = string(decoded)
			}
			for _, oracle := range []struct {
				value string
				want  bool
			}{{fixture.miss1, false}, {candidate, fixture.match}, {fixture.miss2, false}} {
				if got := re.MatchString(oracle.value) != fixture.negate; got != oracle.want {
					t.Fatalf("invalid hard oracle pattern=%q input=%q negate=%t got=%t want=%t", fixture.pattern, oracle.value, fixture.negate, got, oracle.want)
				}
			}
			rt, conn := eventWireClient(t, false)
			cfg := *rt.Config()
			cfg.Sites = append(cfg.Sites[:0:0], cfg.Sites...)
			p := rt.FusionPolicy("site-a")
			p.EnableSemantic, p.AutoBanTTLSec = false, 0
			cfg.Sites[0].Fusion = &p
			if err := rt.ReloadChecked(&cfg); err != nil {
				t.Fatal(err)
			}
			op, actions := "@rx", ""
			if fixture.negate {
				op = "!@rx"
			}
			if fixture.capture {
				actions = ",capture"
			}
			message := "prefilter soundness wire fixture"
			if fixture.capture {
				message = "capture=%{TX:1}"
			}
			body := fmt.Sprintf(`SecRule ARGS:token "%s %s" "id:918190,phase:2,t:none%s,deny,status:403,log%s,msg:'%s',severity:'CRITICAL'"`, op, fixture.pattern, fixture.transform, actions, message)
			rt.Engine().Load(map[string]string{"prefilter.conf": body})
			if errs := rt.Engine().Stats().Errors; len(errs) != 0 {
				t.Fatal(errs)
			}
			for _, form := range []bool{false, true} {
				beforeMiss, afterMiss := fixture.miss1, fixture.miss2
				if fixture.transform != "" {
					beforeMiss, afterMiss = hex.EncodeToString([]byte(beforeMiss)), hex.EncodeToString([]byte(afterMiss))
				}
				for i, tc := range []struct {
					name, value string
					block       bool
				}{{"before", beforeMiss, false}, {"candidate", fixture.input, fixture.match}, {"after", afterMiss, false}} {
					t.Run(fmt.Sprintf("form_%t/%s", form, tc.name), func(t *testing.T) {
						ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
						defer cancel()
						// A matching candidate in other must never satisfy ARGS:token.
						token := "token=" + url.QueryEscape(tc.value) + "&other=" + url.QueryEscape(fixture.input)
						h := &wafpb.HTTPContext{SiteId: "site-a", TraceId: fmt.Sprintf("prefilter-%s-%t-%d", fixture.name, form, i), ClientIp: "192.0.2.99", Method: "GET", Uri: "/prefilter//wire/%2e?keep=%2f+%20"}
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
								if evidence.Extra["rule_id"] != "918190" {
									t.Errorf("%s prefilter match lost deny rule identity: %v", result.name, evidence)
								}
								if fixture.capture && evidence.Reason != "capture=ſelect" {
									t.Errorf("%s capture value lost original Unicode bytes: reason=%q", result.name, evidence.Reason)
								}
							}
						}
						if !proto.Equal(h, original) {
							t.Errorf("RPC calls mutated original HTTP context: got=%v want=%v", h, original)
						}
						if bans := rt.Fusion().Bans(); len(bans) != 0 {
							t.Errorf("prefilter fixture created IP bans: %+v", bans)
						}
					})
				}
			}
		})
	}
}
