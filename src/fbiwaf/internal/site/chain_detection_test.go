package site

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
	"fbiwaf/internal/fusion"
	"fbiwaf/internal/rules"
)

func TestSecRuleChainGateway(t *testing.T) {
	for _, nodes := range []int{2, 3} {
		for _, fused := range []bool{false, true} {
			t.Run(fmt.Sprintf("nodes_%d/fusion_%t", nodes, fused), func(t *testing.T) {
				var calls atomic.Int32
				origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					_, _ = io.WriteString(w, "origin-ok")
				}))
				t.Cleanup(origin.Close)
				logger, err := audit.New(t.TempDir(), 1, 100, false)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = logger.Close() })
				body := `SecRule REQUEST_METHOD "@streq POST" "id:918050,phase:2,deny,status:403,log,msg:'chain gateway fixture',severity:'CRITICAL',setvar:tx.inbound_anomaly_score=+5,chain"` + "\n"
				if nodes == 3 {
					body += `SecRule ARGS:token "@streq hit" "nolog,chain"` + "\n"
					body += `SecRule ARGS:tail "@streq hit" "nolog"`
				} else {
					body += `SecRule ARGS:token "@streq hit" "nolog"`
				}
				engine := rules.New(rules.Options{})
				engine.Load(map[string]string{"chain.conf": body})
				if errs := engine.Stats().Errors; len(errs) != 0 {
					t.Fatal(errs)
				}
				var policy *fusion.Policy
				if fused {
					p := fusion.DefaultPolicy()
					p.EnableSemantic = false
					p.AutoBanTTLSec = 0
					policy = &p
				}
				rt := New(&config.Config{Mode: "block", Sites: []config.Site{{ID: "chain", Domains: []string{"*"}, Upstream: origin.URL, Fusion: policy}}}, engine, logger)
				t.Cleanup(rt.Close)
				gateway := httptest.NewServer(rt)
				t.Cleanup(gateway.Close)
				client := gateway.Client()
				client.Timeout = 5 * time.Second
				cases := []struct {
					name, method, query string
					block               bool
				}{
					{"root_only", "POST", "token=miss&tail=hit", false},
					{"children_only", "GET", "token=hit&tail=hit", false},
					{"all_match", "POST", "token=hit&tail=hit", true},
					{"after_hit_root_only", "POST", "token=miss&tail=hit", false},
					{"after_hit_children_only", "GET", "token=hit&tail=hit", false},
				}
				if nodes == 3 {
					cases = append(cases, struct {
						name, method, query string
						block               bool
					}{"tail_miss", "POST", "token=hit&tail=miss", false})
				}
				wantEvents := make(map[string]bool)
				for _, tc := range cases {
					uri := "/chain/" + tc.name + "?" + tc.query
					wantEvents[uri] = tc.block
					before := calls.Load()
					req, err := http.NewRequest(tc.method, gateway.URL+uri, nil)
					if err != nil {
						t.Fatal(err)
					}
					resp, err := client.Do(req)
					if err != nil {
						t.Fatal(err)
					}
					got, readErr := io.ReadAll(resp.Body)
					_ = resp.Body.Close()
					wantStatus, wantCalls := http.StatusOK, before+1
					if tc.block {
						wantStatus, wantCalls = http.StatusForbidden, before
					}
					if readErr != nil || resp.StatusCode != wantStatus || calls.Load() != wantCalls {
						t.Errorf("%s: status=%d want=%d origin_calls=%d want=%d read_error=%v", tc.name, resp.StatusCode, wantStatus, calls.Load(), wantCalls, readErr)
					}
					if !tc.block && string(got) != "origin-ok" {
						t.Errorf("%s: allowed transaction did not reach origin", tc.name)
					}
				}
				gateway.Close() // Wait for completed request audit writes.
				events := logger.Recent(100)
				if len(events) != len(cases) {
					t.Fatalf("request audit count=%d want=%d", len(events), len(cases))
				}
				for _, event := range events {
					block, ok := wantEvents[event.URI]
					if !ok {
						t.Errorf("unexpected audit URI: %+v", event)
						continue
					}
					delete(wantEvents, event.URI)
					if block {
						if event.RuleID != "918050" || event.ScoreOnly || event.Findings != 1 || event.Status != 403 || (event.Action != "deny" && event.Action != "block") {
							t.Errorf("complete chain lost disruptive root identity: %+v", event)
						}
					} else if event.RuleID != "" || event.Findings != 0 || event.Score != 0 || event.Status != 200 || event.Action != "pass" {
						t.Errorf("incomplete chain gained detection effects: %+v", event)
					}
				}
				if len(wantEvents) != 0 {
					t.Errorf("missing request audits: %v", wantEvents)
				}
				if bans := rt.Fusion().Bans(); len(bans) != 0 {
					t.Errorf("chain fixture created IP bans: %+v", bans)
				}
			})
		}
	}
}
