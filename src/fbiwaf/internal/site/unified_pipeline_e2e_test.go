package site_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"fbiwaf/internal/admin"
	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
	"fbiwaf/internal/rules"
	"fbiwaf/internal/site"
)

type stubDNS struct {
	ptrs  map[string][]string
	hosts map[string][]string
}

func (s stubDNS) LookupAddr(_ context.Context, addr string) ([]string, error) {
	if v, ok := s.ptrs[addr]; ok {
		return v, nil
	}
	return nil, errors.New("nxdomain")
}

func (s stubDNS) LookupHost(_ context.Context, host string) ([]string, error) {
	if v, ok := s.hosts[host]; ok {
		return v, nil
	}
	return nil, errors.New("nxdomain")
}

func TestUnifiedDataPlaneAndAdminControlE2E(t *testing.T) {
	t.Setenv("FBIWAF_DATA_DIR", t.TempDir())

	const cleanHTML = "<!doctype html><html><body>Clean Official Content</body></html>"
	const alteredHTML = "<!doctype html><html><body>Unexpected Altered Page</body></html>"
	var tampered atomic.Bool

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/index.html" && tampered.Load() {
			_, _ = io.WriteString(w, alteredHTML)
			return
		}
		if r.URL.Path == "/index.html" {
			_, _ = io.WriteString(w, cleanHTML)
			return
		}
		_, _ = io.WriteString(w, "UPSTREAM_OK:"+r.URL.Path)
	}))
	defer upstream.Close()

	cfg := config.Default()
	cfg.Mode = config.ModeBlock
	cfg.Admin.User = "admin"
	cfg.Admin.Password = "e2e-password-2026"
	cfg.Admin.AllowPlain = true
	cfg.Admin.Secret = "e2e-secret-key-for-unified-test-32b"
	cfg.Server.TrustedProxies = []string{"127.0.0.1/32", "192.0.2.0/24"}
	cfg.Server.ProxyIPHeader = "X-Forwarded-For"
	cfg.Sites = []config.Site{
		{
			ID:                "shop",
			Name:              "shop",
			Domains:           []string{"shop.test"},
			Upstream:          upstream.URL,
			Mode:              config.ModeBlock,
			Tamper:            true,
			TamperAutoRestore: true,
			TamperGlob:        []string{"/index.html"},
		},
	}

	eng := rules.New(rules.Options{})
	lg, err := audit.New(t.TempDir(), 7, 256, false)
	if err != nil {
		t.Fatal(err)
	}
	defer lg.Close()

	rt := site.New(cfg, eng, lg)
	defer rt.Close()

	srv := admin.New(rt, cfg, "")
	defer srv.Close()
	adminH := srv.Handler()

	callAdmin := func(method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.SetBasicAuth("admin", "e2e-password-2026")
		req.Header.Set("X-Requested-With", "XMLHttpRequest")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		adminH.ServeHTTP(w, req)
		return w
	}

	callData := func(path, clientIP, ua string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "http://shop.test"+path, nil)
		req.Host = "shop.test"
		req.RemoteAddr = "127.0.0.1:43210"
		if clientIP != "" {
			req.Header.Set("X-Forwarded-For", clientIP)
		}
		if ua != "" {
			req.Header.Set("User-Agent", ua)
		}
		w := httptest.NewRecorder()
		rt.ServeHTTP(w, req)
		return w
	}

	// 1) 26+ CMS Virtual Patch live block + live Console toggle -> pass
	if w := callData("/xmlrpc.php", "114.114.114.114", "Mozilla/5.0"); w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for wordpress /xmlrpc.php, got %d", w.Code)
	}
	if w := callAdmin(http.MethodPut, "/api/v1/cms-profiles", map[string]any{"id": "wordpress", "enabled": false}); w.Code != http.StatusOK {
		t.Fatalf("admin cms toggle failed: %d %s", w.Code, w.Body.String())
	}
	if w := callData("/xmlrpc.php", "114.114.114.114", "Mozilla/5.0"); w.Code != http.StatusOK {
		t.Fatalf("expected 200 after disabling wordpress profile via console, got %d", w.Code)
	}

	// 2) GeoIP / Cloud IDC live enforcement via Console API
	if w := callAdmin(http.MethodPut, "/api/v1/geoip", map[string]any{
		"enabled":   true,
		"action":    "block",
		"block_idc": true,
	}); w.Code != http.StatusOK {
		t.Fatalf("admin geoip PUT failed: %d %s", w.Code, w.Body.String())
	}
	// Alibaba Cloud IDC IP blocked
	if w := callData("/products", "47.74.10.2", "Mozilla/5.0"); w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for Cloud IDC IP, got %d", w.Code)
	}
	// Ordinary CN IP passes
	if w := callData("/products", "114.114.114.114", "Mozilla/5.0"); w.Code != http.StatusOK {
		t.Fatalf("expected 200 for ordinary CN IP, got %d", w.Code)
	}
	// Switch GeoIP action to challenge -> 429 challenge page
	if w := callAdmin(http.MethodPut, "/api/v1/geoip", map[string]any{
		"enabled":   true,
		"action":    "challenge",
		"block_idc": true,
	}); w.Code != http.StatusOK {
		t.Fatalf("admin geoip challenge PUT failed: %d", w.Code)
	}
	if w := callData("/products", "47.74.10.2", "Mozilla/5.0"); w.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 challenge for Cloud IDC IP, got %d", w.Code)
	}
	// Disable GeoIP before spider check
	_ = callAdmin(http.MethodPut, "/api/v1/geoip", map[string]any{"enabled": false, "action": "block"})

	// 3) Fake-Spider rDNS live enforcement + Verified Good Crawler pass
	rt.SpiderVerifier().SetResolver(stubDNS{
		ptrs: map[string][]string{
			"66.249.66.1":  {"crawl-66-249-66-1.googlebot.com."},
			"203.0.113.99": {"spoof.googlebot.com."},
		},
		hosts: map[string][]string{
			"crawl-66-249-66-1.googlebot.com": {"66.249.66.1"},
			"spoof.googlebot.com":             {"66.249.66.2"},
		},
	})
	if w := callAdmin(http.MethodPut, "/api/v1/bot-policy", map[string]any{
		"enabled":           true,
		"action":            "block",
		"cache_ttl_sec":     600,
		"lookup_timeout_ms": 200,
	}); w.Code != http.StatusOK {
		t.Fatalf("admin bot-policy PUT failed: %d %s", w.Code, w.Body.String())
	}
	if w := callData("/articles", "203.0.113.99", "Mozilla/5.0 (compatible; Googlebot/2.1)"); w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for fake Googlebot, got %d", w.Code)
	}
	if w := callData("/articles", "66.249.66.1", "Mozilla/5.0 (compatible; Googlebot/2.1)"); w.Code != http.StatusOK {
		t.Fatalf("expected 200 for genuine Googlebot, got %d", w.Code)
	}

	// 4) Tamper Auto-Restore zero-downtime recovery
	if err := rt.ApproveTamperBaseline("shop", "/index.html", []byte(cleanHTML)); err != nil {
		t.Fatalf("ApproveTamperBaseline failed: %v", err)
	}
	if w := callData("/index.html", "114.114.114.114", "Mozilla/5.0"); w.Code != http.StatusOK || w.Body.String() != cleanHTML {
		t.Fatalf("expected clean 200 HTML, got %d %q", w.Code, w.Body.String())
	}
	// Upstream gets altered -> WAF auto-restores approved clean HTML with 200 OK
	tampered.Store(true)
	wRestored := callData("/index.html", "114.114.114.114", "Mozilla/5.0")
	if wRestored.Code != http.StatusOK {
		t.Fatalf("expected 200 auto-restored response, got %d", wRestored.Code)
	}
	if wRestored.Header().Get("X-FBI-Tamper") != "restored" {
		t.Fatalf("expected X-FBI-Tamper: restored header, got %q", wRestored.Header().Get("X-FBI-Tamper"))
	}
	if wRestored.Body.String() != cleanHTML {
		t.Fatalf("expected approved clean HTML body, got %q", wRestored.Body.String())
	}

	// 5) Shared live PolicyIR snapshot reflects live revision updates
	wSnap := callAdmin(http.MethodGet, "/api/v1/policy-snapshot", nil)
	if wSnap.Code != http.StatusOK || !bytes.Contains(wSnap.Body.Bytes(), []byte(`"compiled":true`)) {
		t.Fatalf("unexpected live policy-snapshot response: %d %s", wSnap.Code, wSnap.Body.String())
	}

	// 6) All-Defense Self-Learning & Self-Iteration closed-loop HTTP E2E:
	// Novel bypass passes initially -> fed to /api/v1/autoevolve/ingest -> immediately blocked 403 -> rollback restores 200
	novelPath := "/search?q=novel_bypass_evasion_sig_88421"
	if w := callData(novelPath, "114.114.114.114", "Mozilla/5.0"); w.Code != http.StatusOK {
		t.Fatalf("expected novel bypass to pass before learning, got %d", w.Code)
	}
	wLearn := callAdmin(http.MethodPost, "/api/v1/autoevolve/ingest", map[string]any{
		"kind":        "bypass_detected",
		"source":      "rasp",
		"site_id":     "shop",
		"method":      "GET",
		"path":        "/search",
		"query":       "q=novel_bypass_evasion_sig_88421",
		"payload":     "novel_bypass_evasion_sig_88421",
		"attack_type": "rce",
		"bypass_note": "E2E bypass vaccination test",
	})
	if wLearn.Code != http.StatusOK {
		t.Fatalf("autoevolve ingest failed: %d %s", wLearn.Code, wLearn.Body.String())
	}
	// Very next HTTP request with same bypass is immediately blocked!
	if w := callData(novelPath, "114.114.114.114", "Mozilla/5.0"); w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 immediately after self-learning vaccination, got %d", w.Code)
	}
	// Benign business request remains 200 OK (zero FP)
	if w := callData("/products", "114.114.114.114", "Mozilla/5.0"); w.Code != http.StatusOK {
		t.Fatalf("expected benign /products to stay 200 after self-learning, got %d", w.Code)
	}
	// Rollback to gen 0 cleanly restores
	if w := callAdmin(http.MethodPost, "/api/v1/autoevolve/rollback", map[string]any{"generation": 0}); w.Code != http.StatusOK {
		t.Fatalf("autoevolve rollback failed: %d %s", w.Code, w.Body.String())
	}
	if w := callData(novelPath, "114.114.114.114", "Mozilla/5.0"); w.Code != http.StatusOK {
		t.Fatalf("expected 200 after rolling back generation 0, got %d", w.Code)
	}

	// 7) 6-Layer Signature-Independent 0day Defense Shield live E2E:
	// Parser differential (/..;/) -> 403
	if w := callData("/public/..;/admin/secret", "114.114.114.114", "Mozilla/5.0"); w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for 0day path differential, got %d", w.Code)
	}
	// Prototype pollution JSON body -> 403
	protoReq := httptest.NewRequest(http.MethodPost, "http://shop.test/api/profile", bytes.NewReader([]byte(`{"__proto__":{"isAdmin":true}}`)))
	protoReq.Host = "shop.test"
	protoReq.RemoteAddr = "127.0.0.1:43210"
	protoReq.Header.Set("X-Forwarded-For", "114.114.114.114")
	protoReq.Header.Set("Content-Type", "application/json")
	wProto := httptest.NewRecorder()
	rt.ServeHTTP(wProto, protoReq)
	if wProto.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for 0day prototype pollution, got %d", wProto.Code)
	}
	// Admin /api/v1/zeroday diagnostic test endpoint
	if w := callAdmin(http.MethodPost, "/api/v1/zeroday/test", map[string]any{
		"method":        "POST",
		"uri":           "/public/..;/admin",
		"outbound_body": "uid=0(root) gid=0(root)",
	}); w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte(`"egress_killswitch"`)) {
		t.Fatalf("zeroday diagnostic API failed: %d %s", w.Code, w.Body.String())
	}
}
