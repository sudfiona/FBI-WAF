package admin

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/cc"
	"fbiwaf/internal/config"
	"fbiwaf/internal/feedhub"
	"fbiwaf/internal/fusion"
	"fbiwaf/internal/rules"
)

type v1TestRuntime struct {
	mu      sync.RWMutex
	cfg     *config.Config
	center  *fusion.Center
	engine  *rules.Engine
	logger  *audit.Logger
	feedHub *feedhub.Hub
}

func (rt *v1TestRuntime) Reload(c *config.Config) {
	rt.mu.Lock()
	rt.cfg = c
	rt.mu.Unlock()
	for _, st := range c.Sites {
		if st.Fusion != nil {
			_ = rt.center.SetPolicy(st.ID, *st.Fusion)
		}
	}
}
func (rt *v1TestRuntime) Config() *config.Config              { rt.mu.RLock(); defer rt.mu.RUnlock(); return rt.cfg }
func (rt *v1TestRuntime) Fusion() *fusion.Center              { return rt.center }
func (rt *v1TestRuntime) Engine() *rules.Engine               { return rt.engine }
func (rt *v1TestRuntime) Log() *audit.Logger                  { return rt.logger }
func (rt *v1TestRuntime) FeedHub() *feedhub.Hub               { return rt.feedHub }
func (rt *v1TestRuntime) CCStats() (int64, int64, int64, int) { return 0, 0, 0, 0 }
func (rt *v1TestRuntime) BanIP(string, int) error             { return nil }
func (rt *v1TestRuntime) CCBans() []cc.BanInfo                { return nil }
func (rt *v1TestRuntime) Unban(string) bool                   { return false }
func newV1Test(t *testing.T) (*Server, *v1TestRuntime) {
	t.Helper()
	c := config.Default()
	c.Admin.User = "admin"
	c.Admin.Password = "testing-password-2026"
	c.Admin.AllowPlain = true
	c.Admin.Secret = "a-fresh-testing-secret-for-hmac"
	c.Admin.APIToken = strings.Repeat("test-token-", 4)
	c.Sites = []config.Site{{ID: "demo", Name: "demo", Domains: []string{"example.test"}, Upstream: "http://127.0.0.1:8080", Mode: config.ModeBlock}}
	p := fusion.DefaultPolicy()
	c.Sites[0].Fusion = &p
	center := fusion.NewCenter(fusion.Options{})
	t.Cleanup(center.Close)
	rt := &v1TestRuntime{cfg: c, center: center, engine: rules.New(rules.Options{})}
	_ = center.SetPolicy("demo", p)
	path := filepath.Join(t.TempDir(), "config.json")
	if e := config.Save(c, path); e != nil {
		t.Fatal(e)
	}
	return New(rt, c, path), rt
}
func requestV1(s *Server, method, path, body, token string, cert *x509.Certificate) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.RemoteAddr = "127.0.0.1:32100"
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	if cert != nil {
		r.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}}
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w
}
func assertEnvelope(t *testing.T, w *httptest.ResponseRecorder, status int) {
	t.Helper()
	if w.Code != status {
		t.Fatalf("status=%d expected=%d body=%s", w.Code, status, w.Body.String())
	}
	var e struct {
		Code int             `json:"code"`
		Msg  string          `json:"msg"`
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &e); err != nil || e.Code != status || e.Msg == "" || len(e.Data) == 0 {
		t.Fatalf("invalid envelope %s (%v)", w.Body.String(), err)
	}
}

func TestV1AuthenticationAndLimits(t *testing.T) {
	s, rt := newV1Test(t)
	token := rt.cfg.Admin.APIToken
	assertEnvelope(t, requestV1(s, "GET", "/api/v1/sites", "", "", nil), 401)
	assertEnvelope(t, requestV1(s, "GET", "/api/v1/sites", "", rt.cfg.Admin.Secret, nil), 401)
	assertEnvelope(t, requestV1(s, "GET", "/api/v1/sites", "", token, nil), 200)
	r := httptest.NewRequest("GET", "/api/v1/sites", nil)
	r.SetBasicAuth(rt.cfg.Admin.User, rt.cfg.Admin.Password)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	assertEnvelope(t, w, 200)
	assertEnvelope(t, requestV1(s, "PATCH", "/api/v1/sites", "{}", token, nil), 405)
	assertEnvelope(t, requestV1(s, "POST", "/api/v1/sites", `{"domain":"x.test","upstream":"http://localhost","unknown":true}`, token, nil), 400)
	assertEnvelope(t, requestV1(s, "PUT", "/api/v1/sites/demo/policy", "null", token, nil), 400)
	assertEnvelope(t, requestV1(s, "PUT", "/api/v1/sites/demo/policy", `{"observe_only":true} {}`, token, nil), 400)
	assertEnvelope(t, requestV1(s, "PUT", "/api/v1/sites/demo/policy", `{"x":"`+strings.Repeat("a", MaxBodyBytes)+`"}`, token, nil), 413)
	r = httptest.NewRequest("PUT", "/api/v1/sites/demo/policy", strings.NewReader(`{"observe_only":true}`))
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "https://evil.test")
	w = httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	assertEnvelope(t, w, 403)
	rt.cfg.Admin.ManagementAllowedCIDR = []string{"192.0.2.0/24"}
	assertEnvelope(t, requestV1(s, "GET", "/api/v1/sites", "", token, nil), 403)
}

func TestV1SitesPolicyPersistenceAndConcurrentLists(t *testing.T) {
	s, rt := newV1Test(t)
	token := rt.cfg.Admin.APIToken
	assertEnvelope(t, requestV1(s, "POST", "/api/v1/sites", `{"id":"shop","domain":"shop.test","upstream":"https://origin.test","enable":false}`, token, nil), 200)
	assertEnvelope(t, requestV1(s, "POST", "/api/v1/sites", `{"id":"shop","domain":"shop2.test","upstream":"https://origin.test"}`, token, nil), 409)
	assertEnvelope(t, requestV1(s, "PUT", "/api/v1/sites/demo/policy", `{"observe_only":true,"auto_ban_ttl_sec":0}`, token, nil), 200)
	assertEnvelope(t, requestV1(s, "PUT", "/api/v1/sites/demo/policy", `{"block_threshold":0.1}`, token, nil), 400)
	disk, e := config.Load(s.path)
	if e != nil {
		t.Fatal(e)
	}
	if disk.Sites[0].Fusion == nil || !disk.Sites[0].Fusion.ObserveOnly || disk.Sites[0].Fusion.AutoBanTTLSec != 0 {
		t.Fatal("policy did not persist")
	}
	if disk.Sites[1].Mode != config.ModeOff {
		t.Fatal("enable:false not applied")
	}
	var wg sync.WaitGroup
	codes := make(chan int, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			w := requestV1(s, "POST", "/api/v1/global/blacklist", fmt.Sprintf(`{"ip":"192.0.2.%d"}`, i+1), token, nil)
			codes <- w.Code
		}(i)
	}
	wg.Wait()
	close(codes)
	for code := range codes {
		if code != 200 {
			t.Fatalf("concurrent mutation status %d", code)
		}
	}
	if len(rt.Config().ACL.IPBlacklist) != 16 {
		t.Fatalf("lost concurrent writes: %v", rt.Config().ACL.IPBlacklist)
	}
	assertEnvelope(t, requestV1(s, "POST", "/api/v1/sites/demo/whitelist", `{"type":"path","value":"/health"}`, token, nil), 200)
	assertEnvelope(t, requestV1(s, "DELETE", "/api/v1/sites/demo/whitelist", `{"type":"path","value":"/health"}`, token, nil), 200)
	assertEnvelope(t, requestV1(s, "DELETE", "/api/v1/sites/shop", "", token, nil), 200)
	assertEnvelope(t, requestV1(s, "DELETE", "/api/v1/sites/demo", "", token, nil), 400)
}

func TestV1AlertFiltersAndFeedback(t *testing.T) {
	s, rt := newV1Test(t)
	token := rt.cfg.Admin.APIToken
	req := fusion.HTTPContext{TraceID: "trace-test", SiteID: "demo", ClientIP: "192.0.2.50", Method: "POST", URI: "/search", RawPath: "/search", RawBody: []byte("evidence")}
	rt.center.Detect(context.Background(), req, []fusion.Result{{Source: fusion.ModuleRuleEngine, RiskLevel: fusion.RiskCritical, Confidence: 1, Verdict: fusion.Block, Evidences: []fusion.Evidence{{Source: fusion.ModuleRuleEngine, AttackType: "sqli", Confidence: 1}}}})
	alerts := rt.center.Alerts()
	if len(alerts) != 1 {
		t.Fatal("seed alert missing")
	}
	w := requestV1(s, "GET", "/api/v1/alerts?trace_id=other", "", token, nil)
	assertEnvelope(t, w, 200)
	if !bytes.Contains(w.Body.Bytes(), []byte(`"alerts":[]`)) {
		t.Fatalf("filter failed %s", w.Body.String())
	}
	assertEnvelope(t, requestV1(s, "GET", "/api/v1/alerts?start_time=bad", "", token, nil), 400)
	assertEnvelope(t, requestV1(s, "PUT", "/api/v1/alerts/"+alerts[0].ID, `{"status":"false_positive","note":"verified benign"}`, token, nil), 200)
	if !rt.center.Alerts()[0].FalsePositive || len(rt.center.Samples()) != 1 {
		t.Fatal("feedback did not create sample")
	}
	assertEnvelope(t, requestV1(s, "PUT", "/api/v1/alerts/"+alerts[0].ID, `{"status":"resolved","note":"closed"}`, token, nil), 200)
	assertEnvelope(t, requestV1(s, "GET", "/api/v1/webhook", "", token, nil), 200)
}

func TestV1AlertDetailSanitizesRetainedRequestAndSystemViews(t *testing.T) {
	s, rt := newV1Test(t)
	lg, err := audit.New(t.TempDir(), 1, 10, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lg.Close() })
	rt.logger = lg
	token := rt.cfg.Admin.APIToken
	req := fusion.HTTPContext{
		TraceID: "trace-detail", SiteID: "demo", ClientIP: "192.0.2.77",
		Method: "POST", URI: "/login?password=secret&next=%2Fhome",
		RawPath: "/login", RawBody: []byte(`{"username":"alice","password":"secret"}`),
		Headers: map[string]string{"Content-Type": "application/json", "Authorization": "Bearer secret", "Host": "example.test"},
	}
	rt.center.Detect(context.Background(), req, []fusion.Result{{Source: fusion.ModuleRuleEngine, RiskLevel: fusion.RiskHigh, Confidence: 1, Verdict: fusion.Block, Evidences: []fusion.Evidence{{Source: fusion.ModuleRuleEngine, AttackType: "sqli", Confidence: 1}}}})
	alerts := rt.center.Alerts()
	if len(alerts) != 1 {
		t.Fatal("seed alert missing")
	}
	w := requestV1(s, "GET", "/api/v1/alerts/"+alerts[0].ID, "", token, nil)
	assertEnvelope(t, w, 200)
	for _, secret := range []string{"Bearer secret", `"password":"secret"`, "password=secret"} {
		if bytes.Contains(w.Body.Bytes(), []byte(secret)) {
			t.Fatalf("detail leaked %q: %s", secret, w.Body.String())
		}
	}
	if !bytes.Contains(w.Body.Bytes(), []byte(`"request_capture_available":true`)) {
		t.Fatalf("sanitized request capture missing: %s", w.Body.String())
	}
	assertEnvelope(t, requestV1(s, "GET", "/api/v1/system/health", "", token, nil), 200)
	assertEnvelope(t, requestV1(s, "GET", "/api/v1/system/license", "", token, nil), 200)
	assertEnvelope(t, requestV1(s, "GET", "/api/v1/stats/timeseries?window=10&bucket_seconds=60", "", token, nil), 200)
}

func TestV1ProbeCertificateBoundaryAndMirror(t *testing.T) {
	s, rt := newV1Test(t)
	token := rt.cfg.Admin.APIToken
	u, _ := url.Parse("spiffe://fbiwaf/site/demo/probe/probe-1")
	cert := &x509.Certificate{URIs: []*url.URL{u}}
	heartbeat := `{"id":"probe-1","site_id":"demo","runtime":"java","version":"1.0"}`
	assertEnvelope(t, requestV1(s, "POST", "/api/v1/rasp/heartbeat", heartbeat, token, nil), 401)
	assertEnvelope(t, requestV1(s, "POST", "/api/v1/rasp/heartbeat", heartbeat, "", cert), 200)
	assertEnvelope(t, requestV1(s, "POST", "/api/v1/rasp/heartbeat", `{"id":"probe-1","site_id":"other","runtime":"java"}`, "", cert), 403)
	assertEnvelope(t, requestV1(s, "PUT", "/api/v1/rasp/probes", `{"id":"probe-1","mode":"block"}`, token, nil), 200)
	assertEnvelope(t, requestV1(s, "POST", "/api/v1/rasp/heartbeat", heartbeat, "", cert), 200)
	if rt.center.Probes()[0].Mode != "block" {
		t.Fatal("heartbeat overwrote operator policy")
	}
	rt.cfg.Sites[0].RunMode = "mirror"
	event := `{"probe_id":"probe-1","trace_id":"event-1","site_id":"demo","client_ip":"192.0.2.88","risk_level":5,"hook_type":"sql","is_mirror_traffic":false}`
	assertEnvelope(t, requestV1(s, "POST", "/api/v1/rasp/events", event, "", cert), 200)
	deadline := time.Now().Add(time.Second)
	for len(rt.center.Alerts()) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(rt.center.Alerts()) != 1 || len(rt.center.Bans()) != 0 {
		t.Fatalf("mirror report failed alerts=%d bans=%d", len(rt.center.Alerts()), len(rt.center.Bans()))
	}
	assertEnvelope(t, requestV1(s, "POST", "/api/v1/rasp/events", strings.Replace(event, `"site_id":"demo"`, `"site_id":"other"`, 1), "", cert), 403)
}

func TestV1ConfigRedactionRoundTrip(t *testing.T) {
	s, rt := newV1Test(t)
	before := rt.cfg.Admin
	redacted := redactConfig(rt.cfg)
	b, _ := json.Marshal(redacted)
	restored, e := s.restoreConfigSecrets(b)
	if e != nil {
		t.Fatal(e)
	}
	var after config.Config
	if e = json.Unmarshal(restored, &after); e != nil {
		t.Fatal(e)
	}
	if after.Admin.Password != before.Password || after.Admin.Secret != before.Secret || after.Admin.APIToken != before.APIToken {
		t.Fatal("redacted round trip changed credentials")
	}
	if bytes.Contains(b, []byte(before.APIToken)) {
		t.Fatal("token leaked in config read")
	}
}
