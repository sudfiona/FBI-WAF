package site

import (
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
	"fbiwaf/internal/fusion"
	"fbiwaf/internal/rules"
)

func TestStringPositionGateway(t *testing.T) {
	// ModSecurity 98f35453fc7e555bf7e2a1ed663e4b908bbada55 contains/begins_with/ends_with use case-sensitive byte positions after target expansion.
	// Controls surround each candidate. Empty-target controls omit token, since every present value matches.
	requests, expectedHits, hits := 0, 0, 0
	defer func() {
		t.Logf("string position gateway: fixtures=28 modes=2 HTTP requests=%d expected_hits=%d actual_403=%d", requests, expectedHits, hits)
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
		for _, fused := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/fusion_%t", fixture.name, fused), func(t *testing.T) {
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
				op := "@" + fixture.operator
				if fixture.negate {
					op = "!" + op
				}
				body := fmt.Sprintf(`SecRule ARGS:token "%s %s" "id:918200,phase:2,t:none%s,deny,status:403,log,msg:'string position gateway fixture',severity:'CRITICAL'"`, op, fixture.target, fixture.transform)
				engine := rules.New(rules.Options{})
				engine.Load(map[string]string{"string-position.conf": body})
				if errs := engine.Stats().Errors; len(errs) != 0 {
					t.Fatal(errs)
				}
				var policy *fusion.Policy
				if fused {
					p := fusion.DefaultPolicy()
					p.EnableSemantic, p.AutoBanTTLSec = false, 0
					policy = &p
				}
				rt := New(&config.Config{Mode: "block", Sites: []config.Site{{ID: "string-position", Domains: []string{"*"}, Upstream: origin.URL, Fusion: policy}}}, engine, logger)
				t.Cleanup(rt.Close)
				gateway := httptest.NewServer(rt)
				t.Cleanup(gateway.Close)
				client := gateway.Client()
				client.Timeout = 5 * time.Second
				wantEvents := make(map[string]bool)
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
						// The other argument always contains the candidate: ARGS:token isolates it.
						token := "other=" + url.QueryEscape(candidate) + "&needle=" + url.QueryEscape(needle)
						if !(omitControls && i != 1) {
							token += "&token=" + url.QueryEscape(tc.value)
						}
						uri := fmt.Sprintf("/string-position//wire/%%2e/%t/%d?keep=%%2f+%%20", form, i)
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
						if event.RuleID != "918200" || event.ScoreOnly || event.Findings != 1 || event.Score != 5 || event.Status != 403 || (event.Action != "deny" && event.Action != "block") {
							t.Errorf("string position match lost single deny identity: %+v", event)
						}
					} else if event.RuleID != "" || event.Findings != 0 || event.Score != 0 || event.Status != 200 || event.Action != "pass" {
						t.Errorf("nonmatching string position gained detection effects: %+v", event)
					}
				}
				if len(wantEvents) != 0 {
					t.Errorf("missing request audits: %v", wantEvents)
				}
				if bans := rt.Fusion().Bans(); len(bans) != 0 {
					t.Errorf("string position fixture created IP bans: %+v", bans)
				}
			})
		}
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
