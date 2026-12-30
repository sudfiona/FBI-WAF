package site

import (
	"bytes"
	"context"
	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
	"fbiwaf/internal/fusion"
	"fbiwaf/internal/rules"
	"fbiwaf/internal/tx"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestFusionRuleEnginePanicFailsOpenAndForwardsRequest(t *testing.T) {
	p := fusion.DefaultPolicy()
	p.EnableSemantic = false
	rt, calls, _ := gatewayFixture(t, &p, "block", "reverse_proxy", []byte("upstream-ok"))
	rt.ruleDetect = func(tr *tx.Transaction, phase int, _ func(string, string) bool) {
		if phase == 1 {
			tr.AddFinding(tx.Finding{RuleID: "partial", Score: 100, Message: "partial before panic"})
			panic("injected rule engine failure")
		}
	}
	w := gatewayRequest(rt, "/")
	if w.Code != http.StatusOK || w.Body.String() != "upstream-ok" || *calls != 1 {
		t.Fatalf("rule panic did not fail open: status=%d body=%q calls=%d", w.Code, w.Body.String(), *calls)
	}
	if got := rt.Fusion().Alerts(); len(got) != 0 {
		t.Fatalf("panic partial results became alert evidence: %+v", got)
	}
	if got := rt.Log().Recent(10); len(got) != 1 || !strings.Contains(got[0].Msg, "rule_engine_error:") {
		t.Fatalf("rule panic diagnostic missing from audit: %+v", got)
	}
}

func gatewayFixture(t *testing.T, p *fusion.Policy, mode, run string, body []byte) (*Runtime, *int, *string) {
	t.Helper()
	calls := new(int)
	trace := new(string)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*calls++
		*trace = r.Header.Get("X-Trace-ID")
		if r.Header.Get("X-FBIWAF-Client-IP") != "192.0.2.1" {
			t.Errorf("source=%q", r.Header.Get("X-FBIWAF-Client-IP"))
		}
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("X-Trace-ID", "forged-origin")
		w.Write(body)
	}))
	t.Cleanup(origin.Close)
	log, err := audit.New(filepath.Join(t.TempDir(), "audit"), 1, 100, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { log.Close() })
	cfg := &config.Config{Mode: config.Mode(mode), Sites: []config.Site{{ID: "test", Name: "test", Domains: []string{"test.local"}, Upstream: origin.URL, Fusion: p, RunMode: run}}}
	if p != nil && p.DecisionProfile == fusion.DecisionProfileNormalizedV1 {
		cfg.Evidence = config.Evidence{Path: filepath.Join(t.TempDir(), "decision.jsonl"), FailureMode: "limit"}
	}
	engine := rules.New(rules.Options{})
	engine.Load(map[string]string{"test.conf": `SecRule ARGS:test "@streq bad" "id:1,phase:2,deny,status:403,log,msg:'blocked test',severity:'CRITICAL',setvar:tx.inbound_anomaly_score=+5"`})
	rt := New(cfg, engine, log)
	t.Cleanup(rt.Close)
	return rt, calls, trace
}
func gatewayRequest(rt *Runtime, path string) *httptest.ResponseRecorder {
	q := httptest.NewRequest("POST", "http://test.local"+path, strings.NewReader("a=b"))
	q.RemoteAddr = "192.0.2.1:12345"
	q.Header.Set("X-Trace-ID", "forged-client")
	q.Header.Set("X-FBIWAF-Client-IP", "127.0.0.1")
	w := httptest.NewRecorder()
	rt.ServeHTTP(w, q)
	return w
}

func TestFusionGatewayIntegration(t *testing.T) {
	for _, tc := range []struct {
		name, mode, run string
		disable, white  bool
		want, calls     int
	}{{"block", "block", "reverse_proxy", false, false, 403, 0}, {"observe", "monitor", "reverse_proxy", false, false, 200, 1}, {"disabled", "block", "reverse_proxy", true, false, 200, 1}, {"whitelist", "block", "reverse_proxy", false, true, 200, 1}, {"mirror", "block", "mirror", false, false, 204, 0}} {
		t.Run(tc.name, func(t *testing.T) {
			p := fusion.DefaultPolicy()
			p.EnableSemantic = false
			p.AutoBanTTLSec = 0
			if tc.disable {
				p.EnableRuleEngine = false
				p.EnableCMSHarden = false
			}
			if tc.white {
				p.SiteWhitelistPath = []string{"/"}
			}
			rt, calls, trace := gatewayFixture(t, &p, tc.mode, tc.run, []byte("ok"))
			w := gatewayRequest(rt, "/?test=bad")
			if w.Code != tc.want || *calls != tc.calls {
				t.Fatalf("status=%d calls=%d", w.Code, *calls)
			}
			id := w.Header().Get("X-Trace-ID")
			if id == "" || id == "forged-client" || id == "forged-origin" {
				t.Fatalf("trace=%q", id)
			}
			if *calls > 0 && *trace != id {
				t.Fatalf("trace mismatch %q %q", *trace, id)
			}
			if tc.mode == "monitor" || tc.run == "mirror" {
				if len(rt.Fusion().Bans()) != 0 {
					t.Fatal("observation created ban")
				}
			}
		})
	}
}
func TestFusionGatewayMaskAndOversize(t *testing.T) {
	p := fusion.DefaultPolicy()
	p.EnableSemantic = false
	p.AutoBanTTLSec = 0
	rt, _, _ := gatewayFixture(t, &p, "block", "reverse_proxy", []byte("phone 13800138000 id 11010519491231002X"))
	w := gatewayRequest(rt, "/")
	if strings.Contains(w.Body.String(), "13800138000") || !strings.Contains(w.Body.String(), "138****8000") {
		t.Fatalf("body=%q", w.Body.String())
	}
	if len(rt.Fusion().Alerts()) != 1 {
		t.Fatalf("alerts=%d", len(rt.Fusion().Alerts()))
	}
	large := bytes.Repeat([]byte("x"), (4<<20)+256)
	rt2, _, _ := gatewayFixture(t, &p, "block", "reverse_proxy", large)
	w2 := gatewayRequest(rt2, "/")
	got, err := io.ReadAll(w2.Result().Body)
	if err != nil || !bytes.Equal(got, large) {
		t.Fatalf("oversize len=%d want=%d err=%v", len(got), len(large), err)
	}
}

func TestGatewayLegacyObservationACLCC(t *testing.T) {
	for _, mode := range []string{"monitor", "off"} {
		t.Run(mode, func(t *testing.T) {
			rt, calls, _ := gatewayFixture(t, nil, mode, "reverse_proxy", []byte("ok"))
			cfg := rt.Config()
			cfg.ACL.IPBlacklist = []string{"192.0.2.1"}
			cfg.Sites[0].CC.Enabled = true
			cfg.Sites[0].CC.RPS = 1
			cfg.Sites[0].CC.Burst = 1
			cfg.Sites[0].CC.AutoBanSec = 60
			rt.Reload(cfg)
			for i := 0; i < 4; i++ {
				if w := gatewayRequest(rt, "/"); w.Code != 200 {
					t.Fatalf("status=%d", w.Code)
				}
			}
			if *calls != 4 || len(rt.Sites()[0].ccm.ListBans()) != 0 {
				t.Fatal("observation blocked or banned")
			}
		})
	}
}

func TestFusionGatewaySQLiAndMaskSwitch(t *testing.T) {
	p := fusion.DefaultPolicy()
	p.AutoBanTTLSec = 0
	rt, calls, _ := gatewayFixture(t, &p, "block", "cloud_gateway", []byte("ok"))
	w := gatewayRequest(rt, "/?q=1%20UNION%20SELECT%20password%20FROM%20users")
	if w.Code != 403 || *calls != 0 {
		t.Fatalf("SQLi status=%d calls=%d", w.Code, *calls)
	}
	p.EnableResponseDetect = false
	rt2, _, _ := gatewayFixture(t, &p, "block", "reverse_proxy", []byte("13800138000"))
	w2 := gatewayRequest(rt2, "/")
	if w2.Body.String() != "13800138000" {
		t.Fatalf("disabled mask changed body=%q", w2.Body.String())
	}
}

func TestDetectFusionBindsTenantFromMatchedSite(t *testing.T) {
	p := fusion.DefaultPolicy()
	p.EnableSemantic = false
	p.AutoBanTTLSec = 0
	engine := rules.New(rules.Options{})
	engine.Load(map[string]string{"tenant-rpc.conf": `SecRule ARGS:q "@streq bad" "id:99101,phase:2,deny,status:403,log,msg:'tenant RPC fixture',severity:'CRITICAL',setvar:tx.inbound_anomaly_score=+5"`})
	cfg := &config.Config{Mode: "block", Tenants: []config.Tenant{{ID: "tenant-live", Name: "Live tenant"}}, Sites: []config.Site{{ID: "tenant-site", TenantID: "tenant-live", Domains: []string{"tenant.local"}, Upstream: "http://127.0.0.1:1", Fusion: &p}}}
	rt := New(cfg, engine, nil)
	t.Cleanup(rt.Close)
	h := fusion.HTTPContext{TraceID: "rpc-tenant-snapshot", SiteID: "tenant-site", TenantID: "caller-forgery", ClientIP: "192.0.2.9", Method: http.MethodGet, URI: "/?q=bad", Headers: map[string]string{"Host": "tenant.local"}}
	f := rt.DetectFusion(context.Background(), h)
	if f.Verdict != fusion.Block {
		t.Fatalf("fixture not detected: %+v", f)
	}
	alerts := rt.Fusion().Alerts()
	if len(alerts) != 1 || alerts[0].TenantID != "tenant-live" {
		t.Fatalf("RPC caller tenant was trusted: %+v", alerts)
	}
}

func TestFusionResponseContextKeepsRequestTenantSnapshot(t *testing.T) {
	s := &Site{Cfg: config.Site{ID: "site", TenantID: "tenant-after-reload"}}
	tx := tx.New()
	tx.ID = "same-trace"
	req := httptest.NewRequest(http.MethodGet, "http://site.local/", nil)
	req = req.WithContext(context.WithValue(req.Context(), fusionTenantKey{}, "tenant-at-request"))
	h := fusionResponseContext(req, s, tx)
	if h.TenantID != "tenant-at-request" {
		t.Fatalf("response used mutable site tenant: %+v", h)
	}
}

func TestFusionContextDefaultsEmptySiteTenant(t *testing.T) {
	s := &Site{Cfg: config.Site{ID: "legacy-site"}}
	tr := tx.New()
	tr.ID = "legacy-trace"
	h := fusionContext(s, tr)
	if h.TenantID != "default" {
		t.Fatalf("empty site tenant was not defaulted: %+v", h)
	}
}
