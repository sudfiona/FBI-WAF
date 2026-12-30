package admin

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fbiwaf/internal/config"
	"fbiwaf/internal/evidence"
	"fbiwaf/internal/fusion"
)

func identityTokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func newIdentityTest(t *testing.T) (*Server, *v1TestRuntime, string, string) {
	t.Helper()
	s, rt := newV1Test(t)
	t.Cleanup(s.Close)
	a, b := strings.Repeat("tenant-a-token-", 3), strings.Repeat("site-b-token-", 3)
	rt.cfg.Tenants = []config.Tenant{{ID: "tenant-a", Name: "Tenant A"}, {ID: "tenant-b", Name: "Tenant B"}}
	rt.cfg.Sites[0].TenantID = "tenant-a"
	rt.cfg.Sites[0].Upstream = "http://sensitive-origin.internal"
	rt.cfg.Sites = append(rt.cfg.Sites, config.Site{ID: "other", TenantID: "tenant-b", Name: "Other", Domains: []string{"other.test"}, Upstream: "http://private-origin.internal", Mode: config.ModeBlock})
	rt.cfg.Accounts = []config.ManagementAccount{
		{ID: "auditor-a", Username: "auditor-a", Role: "auditor", TenantIDs: []string{"tenant-a"}, TokenHash: identityTokenHash(a)},
		{ID: "analyst-b", Username: "analyst-b", Role: "analyst", SiteIDs: []string{"other"}, TokenHash: identityTokenHash(b)},
	}
	return s, rt, a, b
}

func TestIdentityScopedSitesAndSafeSummaries(t *testing.T) {
	s, rt, a, b := newIdentityTest(t)
	for _, tc := range []struct{ token, own, foreign string }{{a, "demo", "other"}, {b, "other", "demo"}} {
		w := requestV1(s, "GET", "/api/v1/sites", "", tc.token, nil)
		assertEnvelope(t, w, 200)
		if !strings.Contains(w.Body.String(), `"id":"`+tc.own+`"`) || strings.Contains(w.Body.String(), `"id":"`+tc.foreign+`"`) {
			t.Fatalf("bad site scope: %s", w.Body.String())
		}
		for _, forbidden := range []string{"upstream", "ssl", "fusion", "whitelist", "sensitive-origin", "private-origin"} {
			if strings.Contains(w.Body.String(), forbidden) {
				t.Fatalf("site leaked %s: %s", forbidden, w.Body.String())
			}
		}
		assertEnvelope(t, requestV1(s, "GET", "/api/v1/sites/"+tc.own, "", tc.token, nil), 200)
		assertEnvelope(t, requestV1(s, "GET", "/api/v1/sites/"+tc.foreign, "", tc.token, nil), 404)
	}
	w := requestV1(s, "GET", "/api/v1/tenants", "", b, nil)
	assertEnvelope(t, w, 200)
	if strings.Contains(w.Body.String(), "tenant-a") || !strings.Contains(w.Body.String(), "tenant-b") {
		t.Fatalf("explicit site tenant scope: %s", w.Body.String())
	}
	for _, token := range []string{a, rt.cfg.Admin.APIToken} {
		assertEnvelope(t, requestV1(s, "GET", "/api/v1/auth/me", "", token, nil), 200)
	}
	w = requestV1(s, "GET", "/api/v1/accounts", "", rt.cfg.Admin.APIToken, nil)
	assertEnvelope(t, w, 200)
	if strings.Contains(w.Body.String(), "hash") || strings.Contains(w.Body.String(), rt.cfg.Accounts[0].TokenHash) {
		t.Fatalf("account credentials leaked: %s", w.Body.String())
	}
	cp := redactConfig(rt.cfg)
	for i, acct := range cp.Accounts {
		if acct.TokenHash != RedactedPassword || acct.PasswordHash != RedactedPassword || rt.cfg.Accounts[i].TokenHash == RedactedPassword {
			t.Fatal("redaction failed or modified live config")
		}
	}
}

func TestIdentityDenyAllLegacyUnknownAndNonGET(t *testing.T) {
	s, _, a, b := newIdentityTest(t)
	legacy := []string{"/api/overview", "/api/sites", "/api/rules", "/api/events", "/api/config", "/api/reload", "/api/ban", "/api/test", "/api/system", "/api/sites/demo", "/api/rules/items", "/api/rules/disable", "/api/rules/enable", "/api/rules/reload", "/api/rules/validate", "/api/rules/files", "/api/rules/file", "/api/acl", "/api/cc", "/api/cc/bans", "/api/cc/ban", "/api/cc/unban", "/api/defense", "/api/audit/stats", "/api/audit/export", "/api/password", "/api/subscribe", "/api/subscribe/check", "/api/subscribe/apply", "/api/subscribe/rollback", "/api/selftest"}
	denied := append(legacy, "/api/v1", "/api/v1/stats/overview", "/api/v1/stats/timeseries", "/api/v1/samples", "/api/v1/samples/export", "/api/v1/config", "/api/v1/rules", "/api/v1/nodes", "/api/v1/webhook", "/api/v1/system/health", "/api/v1/system/license", "/api/v1/accounts", "/api/v1/global/blacklist", "/api/v1/response-pages", "/api/v1/sites/demo/policy", "/api/v1/sites/demo/whitelist", "/api/v1/rasp/probes", "/api/v1/hips/events", "/unknown", "/healthz", "/")
	for _, token := range []string{a, b} {
		for _, path := range denied {
			assertEnvelope(t, requestV1(s, "GET", path, "", token, nil), 403)
		}
		for _, method := range []string{"POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE"} {
			for _, path := range append(append([]string{}, denied...), "/api/v1/auth/me", "/api/v1/sites", "/api/v1/alerts", "/api/v1/evidence/x", "/api/v1/rasp/events", "/api/v1/hips/events/batch") {
				assertEnvelope(t, requestV1(s, method, path, "{}", token, nil), 403)
			}
		}
	}
}

func TestIdentityBasicCIDRRateLimitAndImmediateRevocation(t *testing.T) {
	s, rt, a, _ := newIdentityTest(t)
	hash, err := HashPassword("auditor-testing-password", 10)
	if err != nil {
		t.Fatal(err)
	}
	rt.cfg.Accounts[0].PasswordHash = hash
	r := httptest.NewRequest("GET", "/api/v1/auth/me", nil)
	r.RemoteAddr = "127.0.0.1:8888"
	r.SetBasicAuth("auditor-a", "auditor-testing-password")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	assertEnvelope(t, w, 200)
	r.URL.Path = "/api/config"
	w = httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	assertEnvelope(t, w, 403)
	rt.cfg.Accounts[0].Disabled = true
	assertEnvelope(t, requestV1(s, "GET", "/api/v1/sites", "", a, nil), 401)
	rt.cfg.Accounts[0].Disabled = false
	rt.cfg.Accounts[0].ExpiresAt = time.Now().Add(-time.Second)
	assertEnvelope(t, requestV1(s, "GET", "/api/v1/sites", "", a, nil), 401)
	rt.cfg.Accounts[0].ExpiresAt = time.Time{}
	rt.cfg.Accounts[0].TokenHash = identityTokenHash(strings.Repeat("rotated-token-", 3))
	assertEnvelope(t, requestV1(s, "GET", "/api/v1/sites", "", a, nil), 401)
	rt.cfg.Accounts[0].TokenHash = identityTokenHash(a)
	rt.cfg.Accounts[0].TenantIDs = nil
	assertEnvelope(t, requestV1(s, "GET", "/api/v1/sites", "", a, nil), 401)
	rt.cfg.Accounts[0].TenantIDs = []string{"tenant-a"}
	rt.cfg.Admin.ManagementAllowedCIDR = []string{"192.0.2.0/24"}
	r = httptest.NewRequest("GET", "/api/v1/sites", nil)
	r.RemoteAddr = "127.0.0.1:8888"
	r.Header.Set("Authorization", "Bearer "+a)
	r.Header.Set("X-Forwarded-For", "192.0.2.4")
	w = httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	assertEnvelope(t, w, 403)
	rt.cfg.Admin.ManagementAllowedCIDR = nil
	assertEnvelope(t, requestV1(s, "GET", "/api/v1/sites", "", a, nil), 200)
	for i := 0; i < failLimit; i++ {
		assertEnvelope(t, requestV1(s, "GET", "/api/v1/sites", "", strings.Repeat("wrong-token-", 3), nil), 401)
	}
	assertEnvelope(t, requestV1(s, "GET", "/api/v1/sites", "", a, nil), 429)
	// A failed restricted identity cannot poison the legacy root limiter.
	assertEnvelope(t, requestV1(s, "GET", "/api/v1/sites", "", rt.cfg.Admin.APIToken, nil), 200)
}

func TestIdentityAlertScopePrecedesPaginationAndOmitsRequests(t *testing.T) {
	s, rt, a, b := newIdentityTest(t)
	for i, site := range []string{"demo", "other", "demo", "other"} {
		_ = rt.center.SetPolicy(site, fusion.DefaultPolicy())
		tenant := rt.cfg.Sites[siteIndex(rt.cfg, site)].TenantID
		rt.center.Detect(context.Background(), fusion.HTTPContext{TraceID: fmt.Sprintf("trace-%d", i), SiteID: site, TenantID: tenant, ClientIP: fmt.Sprintf("192.0.2.%d", i+1), Method: "POST", URI: "/login?password=raw-secret", RawBody: []byte("secret-payload")}, []fusion.Result{{Source: fusion.ModuleRuleEngine, RiskLevel: fusion.RiskCritical, Confidence: 1, Verdict: fusion.Block, Evidences: []fusion.Evidence{{Source: fusion.ModuleRuleEngine, AttackType: "sqli", PayloadSnippet: "sensitive-match", Confidence: 1}}}})
	}
	if len(rt.center.Alerts()) != 4 {
		t.Fatalf("seed alert count %d", len(rt.center.Alerts()))
	}
	for _, token := range []string{a, b} {
		w := requestV1(s, "GET", "/api/v1/alerts?offset=1&limit=1", "", token, nil)
		assertEnvelope(t, w, 200)
		var env struct {
			Data struct {
				Total  int              `json:"total"`
				Alerts []map[string]any `json:"alerts"`
			} `json:"data"`
		}
		if e := json.Unmarshal(w.Body.Bytes(), &env); e != nil {
			t.Fatal(e)
		}
		if env.Data.Total != 2 || len(env.Data.Alerts) != 1 {
			t.Fatalf("global pagination leak: %s", w.Body.String())
		}
		for _, alert := range rt.center.Alerts() {
			expect := 404
			if (token == a && alert.SiteID == "demo") || (token == b && alert.SiteID == "other") {
				expect = 200
			}
			w = requestV1(s, "GET", "/api/v1/alerts/"+alert.ID, "", token, nil)
			assertEnvelope(t, w, expect)
			for _, leaked := range []string{"raw-secret", "secret-payload", "sensitive-match", "192.0.2.", `"evidences"`, `"request"`, `"note"`} {
				if strings.Contains(w.Body.String(), leaked) {
					t.Fatalf("alert leaked %s: %s", leaked, w.Body.String())
				}
			}
		}
	}
}

func TestIdentityEvidenceAuthorizesEntireSnapshotAndHistoricalTenant(t *testing.T) {
	_, base, a, b := newIdentityTest(t)
	store, err := evidence.Open(filepath.Join(t.TempDir(), "journal.jsonl"), evidence.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	for _, record := range []evidence.Record{
		{TraceID: "own-a", SiteID: "demo", TenantID: "tenant-a"},
		{TraceID: "own-b", SiteID: "other", TenantID: "tenant-b"},
		{TraceID: "mixed", SiteID: "demo", TenantID: "tenant-a"},
		{TraceID: "mixed", SiteID: "other", TenantID: "tenant-b"},
		{TraceID: "legacy", SiteID: "demo"},
		{TraceID: "historical", SiteID: "demo", TenantID: "tenant-b"},
	} {
		record.EventType = "final_verdict"
		record.PolicyVersion = "1"
		record.Status = "PARTIAL"
		if _, e := store.Append(record); e != nil {
			t.Fatal(e)
		}
	}
	s := New(&evidenceTestRuntime{base, store}, base.cfg, filepath.Join(t.TempDir(), "config.json"))
	t.Cleanup(s.Close)
	for _, tc := range []struct{ token, own, foreign string }{{a, "own-a", "own-b"}, {b, "own-b", "own-a"}} {
		w := requestV1(s, "GET", "/api/v1/evidence/"+tc.own, "", tc.token, nil)
		assertEnvelope(t, w, 200)
		for _, key := range []string{`"sequence":`, `"prev_hash":`, `"hash":`, `"correction_of":`} {
			if strings.Contains(w.Body.String(), key) {
				t.Fatalf("global journal metadata leaked: %s", w.Body.String())
			}
		}
		if !strings.Contains(w.Body.String(), `"verification_by":"server"`) {
			t.Fatal("missing verification boundary")
		}
		for _, trace := range []string{tc.foreign, "mixed", "legacy", "historical", "missing"} {
			w := requestV1(s, "GET", "/api/v1/evidence/"+trace, "", tc.token, nil)
			assertEnvelope(t, w, 404)
			if strings.Contains(w.Body.String(), "record") {
				t.Fatal("partial evidence escaped")
			}
		}
	}
	for _, trace := range []string{"mixed", "legacy", "historical"} {
		assertEnvelope(t, requestV1(s, "GET", "/api/v1/evidence/"+trace, "", base.cfg.Admin.APIToken, nil), 200)
	}
}

func TestIdentitySitePUTPreservesOmittedTenant(t *testing.T) {
	s, rt, _, _ := newIdentityTest(t)
	assertEnvelope(t, requestV1(s, http.MethodPut, "/api/v1/sites/demo", `{"domain":"example.test","upstream":"http://127.0.0.1:8080"}`, rt.cfg.Admin.APIToken, nil), 200)
	if rt.Config().Sites[0].TenantID != "tenant-a" {
		t.Fatal("site tenant lost by legacy PUT")
	}
}

func TestIdentityAlertHistoricalTenantAndDefaultCompatibility(t *testing.T) {
	s, rt, token, _ := newIdentityTest(t)
	rt.cfg.Sites[0].TenantID = ""
	rt.cfg.Accounts[0].TenantIDs = []string{"default"}
	for i, tenant := range []string{"default", "", "tenant-a"} {
		rt.center.Detect(context.Background(), fusion.HTTPContext{TraceID: fmt.Sprintf("history-%d", i), SiteID: "demo", TenantID: tenant, ClientIP: fmt.Sprintf("192.0.2.%d", i+1)}, []fusion.Result{{Source: fusion.ModuleRuleEngine, RiskLevel: fusion.RiskCritical, Confidence: 1, Verdict: fusion.Block, Evidences: []fusion.Evidence{{Source: fusion.ModuleRuleEngine, AttackType: "sqli", Confidence: 1}}}})
	}
	if len(rt.center.Alerts()) != 3 {
		t.Fatalf("seed alerts missing: %d", len(rt.center.Alerts()))
	}
	assertEnvelope(t, requestV1(s, "GET", "/api/v1/sites/demo", "", token, nil), 200)
	w := requestV1(s, "GET", "/api/v1/alerts", "", token, nil)
	assertEnvelope(t, w, 200)
	if !strings.Contains(w.Body.String(), `"total":1`) {
		t.Fatalf("historical tenant leaked: %s", w.Body.String())
	}
	for _, a := range rt.center.Alerts() {
		status := 404
		if a.TenantID == "default" {
			status = 200
		}
		assertEnvelope(t, requestV1(s, "GET", "/api/v1/alerts/"+a.ID, "", token, nil), status)
		assertEnvelope(t, requestV1(s, "GET", "/api/v1/alerts/"+a.ID, "", rt.cfg.Admin.APIToken, nil), 200)
	}
	// Even an explicit site grant cannot override a historical tenant mismatch.
	rt.cfg.Accounts[0].TenantIDs = nil
	rt.cfg.Accounts[0].SiteIDs = []string{"demo"}
	rt.cfg.Sites[0].TenantID = "tenant-b"
	w = requestV1(s, "GET", "/api/v1/alerts", "", token, nil)
	assertEnvelope(t, w, 200)
	if !strings.Contains(w.Body.String(), `"total":0`) {
		t.Fatalf("recreated site leaked historical alerts: %s", w.Body.String())
	}
}

type identitySnapshotRuntime struct {
	*v1TestRuntime
	first, next *config.Config
	calls       int
}

func (rt *identitySnapshotRuntime) Config() *config.Config {
	rt.calls++
	if rt.calls == 1 {
		return rt.first
	}
	return rt.next
}

func TestIdentityOneConfigSnapshotPerRequest(t *testing.T) {
	_, base, token, _ := newIdentityTest(t)
	next := *base.cfg
	next.Accounts = append([]config.ManagementAccount(nil), base.cfg.Accounts...)
	next.Accounts[0].Disabled = true
	next.Sites = append([]config.Site(nil), base.cfg.Sites...)
	next.Sites[0].TenantID = "tenant-b"
	rt := &identitySnapshotRuntime{v1TestRuntime: base, first: base.cfg, next: &next}
	s := &Server{rt: rt, lim: newFailLimiter(failLimit, failWindow), now: time.Now}
	w := requestV1(s, "GET", "/api/v1/sites/demo", "", token, nil)
	assertEnvelope(t, w, 200)
	if rt.calls != 1 || !strings.Contains(w.Body.String(), `"tenant_id":"tenant-a"`) {
		t.Fatalf("mixed config snapshots: calls=%d body=%s", rt.calls, w.Body.String())
	}
	for _, name := range []string{"X-Content-Type-Options", "Cache-Control", "X-Frame-Options", "Referrer-Policy"} {
		if w.Header().Get(name) == "" {
			t.Errorf("missing hardening header %s", name)
		}
	}
	assertEnvelope(t, requestV1(s, "GET", "/api/v1/sites/demo", "", token, nil), 401)
	if rt.calls != 2 {
		t.Fatalf("expected one current snapshot on next request, got %d calls", rt.calls)
	}
}
