package site

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
	"fbiwaf/internal/fusion"
	"fbiwaf/internal/rules"
)

func identityBoundaryRuntime(t *testing.T, tenant string, observe bool, originHook func()) *Runtime {
	t.Helper()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if originHook != nil {
			originHook()
		}
		_, _ = w.Write([]byte("upstream-ok"))
	}))
	t.Cleanup(origin.Close)
	logger, err := audit.New(filepath.Join(t.TempDir(), "audit"), 1, 100, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logger.Close() })
	p := fusion.PlanPolicy()
	p.ObserveOnly = observe
	p.AutoBanTTLSec = 0
	cfg := &config.Config{Mode: config.ModeBlock, Tenants: []config.Tenant{{ID: "tenant-a", Name: "A"}, {ID: "tenant-b", Name: "B"}}, Sites: []config.Site{{ID: "test", Name: "test", TenantID: tenant, Domains: []string{"test.local"}, Upstream: origin.URL, RunMode: "reverse_proxy", Fusion: &p}}, Evidence: config.Evidence{Path: filepath.Join(t.TempDir(), "decisions.jsonl"), FailureMode: "limit"}}
	engine := rules.New(rules.Options{})
	engine.Load(map[string]string{"test.conf": `SecRule ARGS:test "@streq bad" "id:1,phase:2,deny,status:403,log,msg:'blocked test',severity:'CRITICAL',setvar:tx.inbound_anomaly_score=+5"`})
	rt := New(cfg, engine, logger)
	t.Cleanup(rt.Close)
	if rt.PickSite("test.local") == nil {
		t.Fatal("identity fixture did not publish a site")
	}
	return rt
}

func identityBoundaryCopy(c *config.Config) *config.Config {
	next := *c
	next.Sites = append([]config.Site(nil), c.Sites...)
	next.Tenants = append([]config.Tenant(nil), c.Tenants...)
	next.Accounts = append([]config.ManagementAccount(nil), c.Accounts...)
	return &next
}

func TestIdentityBoundaryReloadRejectsInvalidIdentityWithoutPublication(t *testing.T) {
	rt := identityBoundaryRuntime(t, "tenant-a", true, nil)
	before := rt.Config()
	originalSite := rt.PickSite("test.local")
	for _, tc := range []struct {
		name string
		edit func(*config.Config)
	}{
		{"unknown site tenant", func(c *config.Config) { c.Sites[0].TenantID = "missing" }},
		{"duplicate tenant", func(c *config.Config) { c.Tenants = append(c.Tenants, c.Tenants[0]) }},
		{"privileged account role", func(c *config.Config) {
			c.Accounts = []config.ManagementAccount{{ID: "reader", Username: "reader", Role: "admin", TokenHash: strings.Repeat("0", 64), TenantIDs: []string{"tenant-a"}}}
		}},
		{"unknown account scope", func(c *config.Config) {
			c.Accounts = []config.ManagementAccount{{ID: "reader", Username: "reader", Role: "auditor", TokenHash: strings.Repeat("0", 64), TenantIDs: []string{"missing"}}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			next := identityBoundaryCopy(before)
			tc.edit(next)
			if err := rt.ReloadChecked(next); err == nil {
				t.Fatal("invalid identity was published")
			}
			if rt.Config() != before || rt.PickSite("test.local") != originalSite {
				t.Fatal("rejected reload replaced config or live site")
			}
		})
	}
}

func TestIdentityBoundaryReloadRejectsSameIDTenantHotTransfer(t *testing.T) {
	for _, initial := range []string{"", "default", "tenant-a"} {
		t.Run("from-"+initial, func(t *testing.T) {
			rt := identityBoundaryRuntime(t, initial, true, nil)
			before := rt.Config()
			oldSite := rt.PickSite("test.local")
			next := identityBoundaryCopy(before)
			next.Sites[0].TenantID = "tenant-b"
			if err := rt.ReloadChecked(next); err == nil || !strings.Contains(err.Error(), "tenant transfer") {
				t.Fatalf("hot transfer not rejected: %v", err)
			}
			if rt.Config() != before || rt.PickSite("test.local") != oldSite {
				t.Fatal("hot transfer changed active ownership")
			}
			if initial == "" || initial == "default" {
				equivalent := identityBoundaryCopy(before)
				if initial == "" {
					equivalent.Sites[0].TenantID = "default"
				} else {
					equivalent.Sites[0].TenantID = ""
				}
				if err := rt.ReloadChecked(equivalent); err != nil {
					t.Fatalf("implicit/explicit default should be equivalent: %v", err)
				}
			}
		})
	}
}

func TestIdentityBoundaryDecisionEvidenceCarriesTenantAndAction(t *testing.T) {
	for _, tenant := range []string{"", "tenant-a"} {
		for _, tc := range []struct {
			name, path, verdict string
			observe             bool
			status              int
		}{
			{"allow", "/", "ALLOW", false, 200},
			{"observe", "/?test=bad", "OBSERVE", true, 200},
			{"block", "/?test=bad", "BLOCK", false, 403},
		} {
			t.Run(tenant+"/"+tc.name, func(t *testing.T) {
				rt := identityBoundaryRuntime(t, tenant, tc.observe, nil)
				w := gatewayRequest(rt, tc.path)
				if w.Code != tc.status {
					t.Fatalf("status=%d want=%d body=%s", w.Code, tc.status, w.Body)
				}
				entries, err := rt.EvidenceJournal().Lookup(w.Header().Get("X-Trace-ID"))
				if err != nil || len(entries) != 2 {
					t.Fatalf("entries=%+v err=%v", entries, err)
				}
				wantTenant := tenant
				if wantTenant == "" {
					wantTenant = "default"
				}
				for _, entry := range entries {
					if entry.Record.TenantID != wantTenant || entry.Record.SiteID != "test" || entry.Record.FinalAction != tc.verdict {
						t.Fatalf("ownership/decision mismatch: %+v", entry.Record)
					}
				}
				if entries[0].Record.EventType != "final_verdict" || entries[1].Record.EventType != "action_execution" || entries[1].Record.ExecutionResult != "RESPONSE_ATTEMPTED" || entries[1].PrevHash != entries[0].Hash {
					t.Fatalf("not a coherent final/action pair: %+v", entries)
				}
				events := rt.Log().Recent(1)
				if len(events) != 1 || events[0].FinalVerdict != tc.verdict {
					t.Fatalf("audit verdict mismatch: %+v", events)
				}
			})
		}
	}
}

func TestIdentityBoundaryInFlightEvidenceKeepsOriginalTenantAfterRecreation(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	rt := identityBoundaryRuntime(t, "tenant-a", true, func() { close(entered); <-release })
	released := false
	defer func() {
		if !released {
			close(release)
		}
	}()
	response := make(chan *httptest.ResponseRecorder, 1)
	go func() { response <- gatewayRequest(rt, "/?test=bad") }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("request never reached httptest upstream")
	}
	// Remove/recreate is distinct from a forbidden same-ID direct hot transfer.
	removed := identityBoundaryCopy(rt.Config())
	removed.Sites[0].ID = "placeholder"
	removed.Sites[0].Domains = []string{"placeholder.local"}
	if err := rt.ReloadChecked(removed); err != nil {
		t.Fatal(err)
	}
	recreated := identityBoundaryCopy(removed)
	recreated.Sites[0].ID = "test"
	recreated.Sites[0].TenantID = "tenant-b"
	recreated.Sites[0].Domains = []string{"test.local"}
	if err := rt.ReloadChecked(recreated); err != nil {
		t.Fatal(err)
	}
	close(release)
	released = true
	var w *httptest.ResponseRecorder
	select {
	case w = <-response:
	case <-time.After(5 * time.Second):
		t.Fatal("inflight request did not finish")
	}
	if w.Code != 200 {
		t.Fatalf("inflight status=%d body=%s", w.Code, w.Body)
	}
	entries, err := rt.EvidenceJournal().Lookup(w.Header().Get("X-Trace-ID"))
	if err != nil || len(entries) != 2 {
		t.Fatalf("entries=%+v err=%v", entries, err)
	}
	for _, entry := range entries {
		if entry.Record.TenantID != "tenant-a" {
			t.Fatalf("inflight record retagged to current tenant: %+v", entry.Record)
		}
	}
	if rt.Config().Sites[0].TenantID != "tenant-b" {
		t.Fatal("recreation fixture never changed current tenant")
	}
}
