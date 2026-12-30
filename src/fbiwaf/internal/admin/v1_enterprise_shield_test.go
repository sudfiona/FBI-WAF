package admin

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestV1EnterpriseShieldRoundTripAndRedaction(t *testing.T) {
	srv, rt := newTestAdminServer(t)
	h := srv.Handler()

	doReq := func(method, path string, body any) *httptest.ResponseRecorder {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, rdr)
		req.RemoteAddr = "127.0.0.1:45678"
		req.SetBasicAuth(rt.cfg.Admin.User, "test-admin-password-123")
		req.Header.Set("X-Requested-With", "XMLHttpRequest")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}

	// 1. GET /api/v1/enterprise-shield must route cleanly through serveV1 (200 OK)
	wGet := doReq(http.MethodGet, "/api/v1/enterprise-shield", nil)
	if wGet.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/enterprise-shield expected 200, got %d: %s", wGet.Code, wGet.Body.String())
	}

	// 2. PUT /api/v1/enterprise-shield with honeypots (/.env, /wp-config.php) & JWT secret must NOT trigger console_waf
	wPut := doReq(http.MethodPut, "/api/v1/enterprise-shield", map[string]any{
		"api_shield": map[string]any{
			"enabled":                  true,
			"graphql_max_depth":        6,
			"graphql_block_introspect": true,
			"jwt_validate":             true,
			"jwt_hmac_secret":          "super-secret-jwt-hmac-key-2026",
			"discover_shadow_apis":     true,
		},
		"bot_risk": map[string]any{
			"enabled":         true,
			"ato_enabled":     true,
			"challenge_score": 55,
			"block_score":     85,
		},
		"page_shield": map[string]any{
			"enabled":                  true,
			"harden_cookies":           true,
			"content_security_policy":  "default-src 'self'",
			"monitor_external_scripts": true,
		},
		"upload_guard": map[string]any{"enabled": true},
		"honeypots":    []string{"/.env", "/wp-config.php", "/phpmyadmin", "/.git/config"},
	})
	if wPut.Code != http.StatusOK {
		t.Fatalf("PUT /api/v1/enterprise-shield expected 200, got %d: %s", wPut.Code, wPut.Body.String())
	}

	// 3. GET /api/v1/enterprise-shield & GET /api/config must redact jwt_hmac_secret
	wGet2 := doReq(http.MethodGet, "/api/v1/enterprise-shield", nil)
	if wGet2.Code != http.StatusOK || strings.Contains(wGet2.Body.String(), "super-secret-jwt-hmac-key-2026") {
		t.Fatalf("GET /api/v1/enterprise-shield leaked secret or failed: %d %s", wGet2.Code, wGet2.Body.String())
	}
	wCfg := doReq(http.MethodGet, "/api/config", nil)
	if wCfg.Code != http.StatusOK || strings.Contains(wCfg.Body.String(), "super-secret-jwt-hmac-key-2026") {
		t.Fatalf("GET /api/config leaked jwt_hmac_secret: %d", wCfg.Code)
	}

	// 4. PUT /api/config with redacted config preserves the real jwt_hmac_secret!
	reqCfgPut := httptest.NewRequest(http.MethodPut, "/api/config", bytes.NewReader(wCfg.Body.Bytes()))
	reqCfgPut.RemoteAddr = "127.0.0.1:45678"
	reqCfgPut.SetBasicAuth(rt.cfg.Admin.User, "test-admin-password-123")
	reqCfgPut.Header.Set("X-Requested-With", "XMLHttpRequest")
	reqCfgPut.Header.Set("Content-Type", "application/json")
	wCfgPut := httptest.NewRecorder()
	h.ServeHTTP(wCfgPut, reqCfgPut)
	if wCfgPut.Code != http.StatusOK {
		t.Fatalf("PUT /api/config round-trip failed: %d %s", wCfgPut.Code, wCfgPut.Body.String())
	}
	if srv.rt.Config().APIShield == nil || srv.rt.Config().APIShield.JWTHMACSecret != "super-secret-jwt-hmac-key-2026" {
		t.Fatalf("PUT /api/config clobbered jwt_hmac_secret: %+v", srv.rt.Config().APIShield)
	}
}
