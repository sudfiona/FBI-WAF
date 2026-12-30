package site

import (
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
	"fbiwaf/internal/fusion"
	"fbiwaf/internal/rules"
)

func TestPrefilterDetectionGateway(t *testing.T) {
	// These fixed RE2 examples are a soundness regression corpus, not a claim
	// of full regex compatibility. The standard library checks every hard oracle.
	requests, expectedHits, hits := 0, 0, 0
	defer func() {
		t.Logf("prefilter gateway: fixtures=28 modes=2 HTTP requests=%d expected_hits=%d actual_403=%d", requests, expectedHits, hits)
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
			for _, fused := range []bool{false, true} {
				t.Run(fmt.Sprintf("fusion_%t", fused), func(t *testing.T) {
					var calls atomic.Int32
					origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						calls.Add(1)
						body, err := io.ReadAll(r.Body)
						if err != nil {
							t.Error(err)
						}
						_, _ = io.WriteString(w, r.Proto+"\n"+r.RequestURI+"\n"+string(body))
					}))
					t.Cleanup(origin.Close)
					logger, err := audit.New(t.TempDir(), 1, 100, false)
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { _ = logger.Close() })
					op, actions := "@rx", ""
					if fixture.negate {
						op = "!@rx"
					}
					if fixture.capture {
						actions = ",capture"
					}
					message := "prefilter soundness gateway fixture"
					if fixture.capture {
						message = "capture=%{TX:1}"
					}
					body := fmt.Sprintf(`SecRule ARGS:token "%s %s" "id:918190,phase:2,t:none%s,deny,status:403,log%s,msg:'%s',severity:'CRITICAL'"`, op, fixture.pattern, fixture.transform, actions, message)
					engine := rules.New(rules.Options{})
					engine.Load(map[string]string{"prefilter.conf": body})
					if errs := engine.Stats().Errors; len(errs) != 0 {
						t.Fatal(errs)
					}
					var policy *fusion.Policy
					if fused {
						p := fusion.DefaultPolicy()
						p.EnableSemantic, p.AutoBanTTLSec = false, 0
						policy = &p
					}
					rt := New(&config.Config{Mode: "block", Sites: []config.Site{{ID: "prefilter", Domains: []string{"*"}, Upstream: origin.URL, Fusion: policy}}}, engine, logger)
					t.Cleanup(rt.Close)
					gateway := httptest.NewServer(rt)
					t.Cleanup(gateway.Close)
					client := gateway.Client()
					client.Timeout = 5 * time.Second
					wantEvents := make(map[string]bool)
					for _, form := range []bool{false, true} {
						beforeMiss, afterMiss := fixture.miss1, fixture.miss2
						if fixture.transform != "" {
							beforeMiss, afterMiss = hex.EncodeToString([]byte(beforeMiss)), hex.EncodeToString([]byte(afterMiss))
						}
						for i, tc := range []struct {
							name, value string
							block       bool
						}{{"before", beforeMiss, false}, {"candidate", fixture.input, fixture.match}, {"after", afterMiss, false}} {
							token := "token=" + url.QueryEscape(tc.value) + "&other=" + url.QueryEscape(fixture.input)
							uri := fmt.Sprintf("/prefilter//wire/%%2e/%t/%d?keep=%%2f+%%20", form, i)
							method, wireBody := http.MethodGet, ""
							if form {
								method, wireBody = http.MethodPost, token+"&keep=%2f+%20"
							} else {
								uri += "&" + token
							}
							wantEvents[uri] = tc.block
							req, err := http.NewRequest(method, gateway.URL+uri, strings.NewReader(wireBody))
							if err != nil {
								t.Fatal(err)
							}
							if form {
								req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
							}
							before := calls.Load()
							requests++
							if tc.block {
								expectedHits++
							}
							resp, err := client.Do(req)
							if err != nil {
								t.Fatal(err)
							}
							if resp.StatusCode == http.StatusForbidden {
								hits++
							}
							got, readErr := io.ReadAll(resp.Body)
							_ = resp.Body.Close()
							wantStatus, wantCalls := http.StatusOK, before+1
							if tc.block {
								wantStatus, wantCalls = http.StatusForbidden, before
							}
							if readErr != nil || resp.StatusCode != wantStatus || calls.Load() != wantCalls {
								t.Errorf("form=%t %s value=%q: status=%d want=%d origin_calls=%d want=%d read_error=%v", form, tc.name, tc.value, resp.StatusCode, wantStatus, calls.Load(), wantCalls, readErr)
							}
							if !tc.block && resp.StatusCode == http.StatusOK && string(got) != "HTTP/1.1\n"+uri+"\n"+wireBody {
								t.Errorf("form=%t %s: forwarded request=%q want unchanged %q", form, tc.name, got, "HTTP/1.1\n"+uri+"\n"+wireBody)
							}
						}
					}
					gateway.Close()
					events := logger.Recent(100)
					if len(events) != len(wantEvents) {
						t.Fatalf("request audit count=%d want=%d", len(events), len(wantEvents))
					}
					for _, event := range events {
						block, ok := wantEvents[event.URI]
						if !ok {
							t.Errorf("unexpected audit URI: %+v", event)
							continue
						}
						delete(wantEvents, event.URI)
						if block {
							if event.RuleID != "918190" || event.ScoreOnly || event.Findings != 1 || event.Status != 403 || (event.Action != "deny" && event.Action != "block") {
								t.Errorf("prefilter match lost single deny identity: %+v", event)
							}
							// Fusion's audit message describes its final decision; the
							// legacy audit and both RPC evidence paths retain rule messages.
							if fixture.capture && !fused && event.Msg != "capture=ſelect" {
								t.Errorf("capture value lost original Unicode bytes: message=%q", event.Msg)
							}
						} else if event.RuleID != "" || event.Findings != 0 || event.Score != 0 || event.Status != 200 || event.Action != "pass" {
							t.Errorf("nonmatching prefilter fixture gained detection effects: %+v", event)
						}
					}
					if len(wantEvents) != 0 {
						t.Errorf("missing request audits: %v", wantEvents)
					}
					if bans := rt.Fusion().Bans(); len(bans) != 0 {
						t.Errorf("prefilter fixture created IP bans: %+v", bans)
					}
				})
			}
		})
	}
}
