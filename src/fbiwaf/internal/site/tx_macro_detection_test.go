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

func TestTXMacroDetectionGateway(t *testing.T) {
	for _, fixture := range []struct {
		name, macro, copied string
	}{
		{"dot_group", "%{tx.1}", "hit"},
		{"colon_group", "%{TX:1}", "hit"},
		{"dot_full_match", "%{tx.0}", "prefix-hit"},
	} {
		for _, fused := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/fusion_%t", fixture.name, fused), func(t *testing.T) {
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
				body := fmt.Sprintf(`SecRule ARGS:token "@rx ^prefix-(hit)$" "id:918060,phase:2,pass,noscore,severity:'INFO',capture,setvar:tx.copied=%s"
SecRule TX:copied "@streq %s" "id:918061,phase:2,deny,status:403,log,msg:'TX macro gateway fixture',severity:'CRITICAL'"`, fixture.macro, fixture.copied)
				engine := rules.New(rules.Options{})
				engine.Load(map[string]string{"tx-macro.conf": body})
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
				rt := New(&config.Config{Mode: "block", Sites: []config.Site{{ID: "tx-macro", Domains: []string{"*"}, Upstream: origin.URL, Fusion: policy}}}, engine, logger)
				t.Cleanup(rt.Close)
				gateway := httptest.NewServer(rt)
				t.Cleanup(gateway.Close)
				client := gateway.Client()
				client.Timeout = 5 * time.Second
				wantEvents := make(map[string]bool)
				// Reuse one runtime across alternating transactions to detect TX leaks.
				for i, block := range []bool{false, true, false, true, false} {
					token := "prefix-miss"
					if block {
						token = "prefix-hit"
					}
					uri := fmt.Sprintf("/tx-macro/%d?token=%s", i, token)
					wantEvents[uri] = block
					before := calls.Load()
					resp, err := client.Get(gateway.URL + uri)
					if err != nil {
						t.Fatal(err)
					}
					got, readErr := io.ReadAll(resp.Body)
					_ = resp.Body.Close()
					wantStatus, wantCalls := http.StatusOK, before+1
					if block {
						wantStatus, wantCalls = http.StatusForbidden, before
					}
					if readErr != nil || resp.StatusCode != wantStatus || calls.Load() != wantCalls {
						t.Errorf("transaction %d token=%s: status=%d want=%d origin_calls=%d want=%d read_error=%v", i, token, resp.StatusCode, wantStatus, calls.Load(), wantCalls, readErr)
					}
					if !block && string(got) != "origin-ok" {
						t.Errorf("transaction %d: allowed request did not reach origin", i)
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
						// The pass/noscore capture rule also records a finding.
						if event.RuleID != "918061" || event.ScoreOnly || event.Findings < 1 || event.Status != 403 || (event.Action != "deny" && event.Action != "block") {
							t.Errorf("TX deny rule lost gateway audit identity: %+v", event)
						}
					} else if event.RuleID != "" || event.Findings != 0 || event.Score != 0 || event.Status != 200 || event.Action != "pass" {
						t.Errorf("nonmatching transaction gained TX effects: %+v", event)
					}
				}
				if len(wantEvents) != 0 {
					t.Errorf("missing request audits: %v", wantEvents)
				}
				if bans := rt.Fusion().Bans(); len(bans) != 0 {
					t.Errorf("TX fixture created IP bans: %+v", bans)
				}
			})
		}
	}
}
