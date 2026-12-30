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

func TestOrderedOperatorGateway(t *testing.T) {
	// Ordered comparisons use signed int64 decimal prefixes; overflow saturates by product policy.
	// Each direction has explicit nonmatching values before and after the candidate.
	requests, expectedHits, hits := 0, 0, 0
	defer func() {
		t.Logf("ordered gateway: fixtures=28 modes=2 HTTP requests=%d expected_hits=%d actual_403=%d", requests, expectedHits, hits)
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
				body := fmt.Sprintf(`SecRule ARGS:token "@%s %s" "id:918170,phase:2,t:none%s,deny,status:403,log,msg:'ordered operator gateway fixture',severity:'CRITICAL'"`, fixture.operator, fixture.target, fixture.transform)
				engine := rules.New(rules.Options{})
				engine.Load(map[string]string{"ordered-operator.conf": body})
				if errs := engine.Stats().Errors; len(errs) != 0 {
					t.Fatal(errs)
				}
				var policy *fusion.Policy
				if fused {
					p := fusion.DefaultPolicy()
					p.EnableSemantic, p.AutoBanTTLSec = false, 0
					policy = &p
				}
				rt := New(&config.Config{Mode: "block", Sites: []config.Site{{ID: "ordered-operator", Domains: []string{"*"}, Upstream: origin.URL, Fusion: policy}}}, engine, logger)
				t.Cleanup(rt.Close)
				gateway := httptest.NewServer(rt)
				t.Cleanup(gateway.Close)
				client := gateway.Client()
				client.Timeout = 5 * time.Second
				wantEvents := make(map[string]bool)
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
						// The other argument always contains the candidate: ARGS:token isolates it.
						token := "token=" + url.QueryEscape(tc.value) + "&other=" + url.QueryEscape(candidate)
						uri := fmt.Sprintf("/ordered-operator//wire/%%2e/%t/%d?keep=%%2f+%%20", form, i)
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
						if event.RuleID != "918170" || event.ScoreOnly || event.Findings != 1 || event.Status != 403 || (event.Action != "deny" && event.Action != "block") {
							t.Errorf("ordered match lost single deny identity: %+v", event)
						}
					} else if event.RuleID != "" || event.Findings != 0 || event.Score != 0 || event.Status != 200 || event.Action != "pass" {
						t.Errorf("nonmatching ordered gained detection effects: %+v", event)
					}
				}
				if len(wantEvents) != 0 {
					t.Errorf("missing request audits: %v", wantEvents)
				}
				if bans := rt.Fusion().Bans(); len(bans) != 0 {
					t.Errorf("ordered fixture created IP bans: %+v", bans)
				}
			})
		}
	}
}
