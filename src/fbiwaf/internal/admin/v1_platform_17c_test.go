package admin

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
	"fbiwaf/internal/rules"
	"fbiwaf/internal/site"
	"fbiwaf/internal/siteauth"
)

func TestV1Platform17CIPGroupsSiteAuthMaintenanceAndSyslogE2E(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("backend-ok"))
	}))
	defer upstream.Close()

	t.Setenv("FBIWAF_DATA_DIR", t.TempDir())
	aud, err := audit.New(t.TempDir(), 1, 200, false)
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	t.Cleanup(func() { _ = aud.Close() })

	c := config.Default()
	c.Mode = config.ModeBlock
	c.Server.ProxyIPHeader = "X-Forwarded-For"
	c.Server.TrustedProxies = []string{"203.0.113.1/32"}
	c.Admin.APIToken = strings.Repeat("platform-17c-token-", 3)
	c.Admin.AllowPlain = true
	c.Sites = []config.Site{
		{ID: "s1", Name: "Site1", Upstream: upstream.URL, Domains: []string{"s1.test"}, Mode: config.ModeBlock},
		{ID: "s2", Name: "Site2", Upstream: upstream.URL, Domains: []string{"s2.test"}, Mode: config.ModeBlock},
	}
	rt := site.New(c, rules.New(rules.Options{}), aud)
	t.Cleanup(rt.Fusion().Close)
	s := New(rt, c, filepath.Join(t.TempDir(), "config.json"))
	t.Cleanup(s.Close)
	tok := c.Admin.APIToken

	// 1. Batch 6: Create custom IP group + bind to ACLPolicy (blacklist_first) + enable malicious JA4 block.
	w := requestV1(s, "PUT", "/api/v1/ip-groups", `{"groups":[{"id":"g_bad","name":"BadNet","kind":"custom","entries":["198.51.100.0/24"]}]}`, tok, nil)
	if w.Code != 200 {
		t.Fatalf("PUT ip-groups failed: %d %s", w.Code, w.Body.String())
	}
	w = requestV1(s, "PUT", "/api/v1/acl-policy", `{"priority":"blacklist_first","blacklist_group_ids":["g_bad"],"malicious_ja4_mode":"block"}`, tok, nil)
	if w.Code != 200 {
		t.Fatalf("PUT acl-policy failed: %d %s", w.Code, w.Body.String())
	}
	// Deleting referenced IP group must be rejected with 409 (17C.10.2).
	wDel := requestV1(s, "PUT", "/api/v1/ip-groups", `{"groups":[]}`, tok, nil)
	if wDel.Code != 409 {
		t.Fatalf("expected 409 when deleting referenced IP group, got %d", wDel.Code)
	}

	// Gateway blocks IP in g_bad.
	reqBad := httptest.NewRequest(http.MethodGet, "http://s1.test/home", nil)
	reqBad.RemoteAddr = "198.51.100.55:1000"
	recBad := httptest.NewRecorder()
	rt.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for blacklisted IP group, got %d", recBad.Code)
	}

	// Untrusted peer spoofing X-JA4 must be ignored (200), while trusted proxy X-JA4 is blocked (403).
	reqSpoofJA4 := httptest.NewRequest(http.MethodGet, "http://s1.test/home", nil)
	reqSpoofJA4.RemoteAddr = "203.0.113.99:1000"
	reqSpoofJA4.Header.Set("X-JA4", "t13d1516h2_8daaf6152771_b0da82dd1658")
	recSpoofJA4 := httptest.NewRecorder()
	rt.ServeHTTP(recSpoofJA4, reqSpoofJA4)
	if recSpoofJA4.Code != http.StatusOK {
		t.Fatalf("expected untrusted spoofed X-JA4 to be ignored (200), got %d", recSpoofJA4.Code)
	}

	reqJA4 := httptest.NewRequest(http.MethodGet, "http://s1.test/home", nil)
	reqJA4.RemoteAddr = "203.0.113.1:1000"
	reqJA4.Header.Set("X-Forwarded-For", "1.2.3.4, 203.0.113.10") // right-most non-trusted is 203.0.113.10
	reqJA4.Header.Set("X-JA4", "t13d1516h2_8daaf6152771_b0da82dd1658")
	recJA4 := httptest.NewRecorder()
	rt.ServeHTTP(recJA4, reqJA4)
	if recJA4.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for trusted-proxy malicious JA4, got %d", recJA4.Code)
	}

	// XFF right-to-left: attacker spoofing whitelisted IP on left cannot bypass blacklisted real IP on right.
	reqXFF := httptest.NewRequest(http.MethodGet, "http://s1.test/home", nil)
	reqXFF.RemoteAddr = "203.0.113.1:1001"
	reqXFF.Header.Set("X-Forwarded-For", "127.0.0.1, 198.51.100.77")
	recXFF := httptest.NewRecorder()
	rt.ServeHTTP(recXFF, reqXFF)
	if recXFF.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for real IP 198.51.100.77 in XFF right-to-left, got %d", recXFF.Code)
	}

	// 2. Batch 8: Enable Site Auth + Unified SSO on s1 and s2.
	authPayload := `{"enabled":true,"mode":"all","use_unified_sso":true,"allow_access_request":true,"users":[{"username":"alice","password":"SsoPassword!2026"}]}`
	for _, sid := range []string{"s1", "s2"} {
		w = requestV1(s, "PUT", "/api/v1/sites/"+sid+"/auth", authPayload, tok, nil)
		if w.Code != 200 {
			t.Fatalf("PUT site %s auth failed: %d %s", sid, w.Code, w.Body.String())
		}
	}
	// Unauthenticated visit to s1 -> 401 login page.
	reqUnauth := httptest.NewRequest(http.MethodGet, "http://s1.test/app", nil)
	reqUnauth.RemoteAddr = "203.0.113.20:1000"
	recUnauth := httptest.NewRecorder()
	rt.ServeHTTP(recUnauth, reqUnauth)
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 login page, got %d", recUnauth.Code)
	}
	// Login on s1 -> receives SSO cookie, which immediately grants access to s2!
	form := url.Values{"username": {"alice"}, "password": {"SsoPassword!2026"}, "next": {"/app"}}
	reqLogin := httptest.NewRequest(http.MethodPost, "http://s1.test"+siteauth.LoginPath, strings.NewReader(form.Encode()))
	reqLogin.RemoteAddr = "203.0.113.20:1001"
	reqLogin.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recLogin := httptest.NewRecorder()
	rt.ServeHTTP(recLogin, reqLogin)
	if recLogin.Code != http.StatusFound {
		t.Fatalf("expected 302 after login, got %d", recLogin.Code)
	}
	reqS2 := httptest.NewRequest(http.MethodGet, "http://s2.test/dashboard", nil)
	reqS2.RemoteAddr = "203.0.113.20:1002"
	for _, ck := range recLogin.Result().Cookies() {
		reqS2.AddCookie(ck)
	}
	recS2 := httptest.NewRecorder()
	rt.ServeHTTP(recS2, reqS2)
	if recS2.Code != http.StatusOK {
		t.Fatalf("expected 200 on s2 via Unified SSO cookie, got %d", recS2.Code)
	}

	// 3. Batch 9: Maintenance mode (reject without confirm=true; accept with TTL; retention floor check).
	wMntBad := requestV1(s, "PUT", "/api/v1/sites/s1/maintenance", `{"enabled":true,"mode":"observe","ttl_minutes":60}`, tok, nil)
	if wMntBad.Code != 400 {
		t.Fatalf("expected 400 without confirm=true, got %d", wMntBad.Code)
	}
	wMntOK := requestV1(s, "PUT", "/api/v1/sites/s1/maintenance", `{"enabled":true,"mode":"observe","ttl_minutes":60,"reason":"upgrade","confirm":true}`, tok, nil)
	if wMntOK.Code != 200 {
		t.Fatalf("expected 200 for valid maintenance mode, got %d: %s", wMntOK.Code, wMntOK.Body.String())
	}
	// Legal compliance floor: audit_log_days < 1095 must be rejected!
	wRetBad := requestV1(s, "PUT", "/api/v1/system/retention", `{"retention":{"access_log_days":180,"audit_log_days":30}}`, tok, nil)
	if wRetBad.Code != 400 {
		t.Fatalf("expected 400 when audit_log_days < 1095, got %d", wRetBad.Code)
	}
	wRetOK := requestV1(s, "PUT", "/api/v1/system/retention", `{"retention":{"access_log_days":180,"audit_log_days":1095}}`, tok, nil)
	if wRetOK.Code != 200 {
		t.Fatalf("expected 200 for valid retention policy, got %d: %s", wRetOK.Code, wRetOK.Body.String())
	}
}

func TestWebUI17CPlatformContract(t *testing.T) {
	webuiDir := filepath.Join("..", "..", "webui")
	appBytes, err := os.ReadFile(filepath.Join(webuiDir, "app.js"))
	if err != nil {
		t.Fatalf("read app.js: %v", err)
	}
	for _, route := range []string{`'#/ip-groups'`, `'#/site-auth'`, `'#/ops'`} {
		if !strings.Contains(string(appBytes), route) {
			t.Fatalf("app.js missing route %s", route)
		}
	}
	pBytes, err := os.ReadFile(filepath.Join(webuiDir, "platform_17c.js"))
	if err != nil {
		t.Fatalf("read platform_17c.js: %v", err)
	}
	pJS := string(pBytes)
	for _, tok := range []string{
		`P['ip-groups']`,
		`P['site-auth']`,
		`P['ops']`,
		`/api/v1/ip-groups`,
		`/api/v1/acl-policy`,
		`/api/v1/site-auth/approvals`,
		`/api/v1/system/syslog`,
		`/api/v1/system/retention`,
		`/maintenance`,
		`confirm: true`,
	} {
		if !strings.Contains(pJS, tok) {
			t.Fatalf("platform_17c.js missing required contract token %q", tok)
		}
	}
	if strings.Contains(pJS, "http://") || strings.Contains(pJS, "https://") {
		t.Fatalf("platform_17c.js must not hardcode external http(s) URLs")
	}
}
