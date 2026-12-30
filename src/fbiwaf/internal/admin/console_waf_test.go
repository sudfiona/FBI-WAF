package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"fbiwaf/internal/config"
	"fbiwaf/internal/feedhub"
)

func TestConsoleSelfDefenseWAF(t *testing.T) {
	s, rt := newTestAdminServer(t)
	h := s.Handler()

	// 1. Normal authenticated request succeeds with hardened security headers.
	req1 := httptest.NewRequest("GET", "/api/v1/auth/me", nil)
	req1.RemoteAddr = "198.51.100.10:54321"
	req1.SetBasicAuth(rt.cfg.Admin.User, "test-admin-password-123")
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("expected 200 on normal auth/me, got %d body=%s", rec1.Code, rec1.Body.String())
	}
	if rec1.Header().Get("X-FBI-WAF-Console-Shield") != "active" {
		t.Fatalf("missing X-FBI-WAF-Console-Shield header")
	}
	if rec1.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing X-Frame-Options: DENY header")
	}
	if !strings.Contains(rec1.Header().Get("Content-Security-Policy"), "default-src 'self'") {
		t.Fatalf("missing hardened CSP header")
	}

	// 2. SQLi in query string blocked with 403.
	reqSQLi := httptest.NewRequest("GET", "/?id=1'%20UNION%20SELECT%201,2,3--", nil)
	reqSQLi.RemoteAddr = "198.51.100.20:11111"
	recSQLi := httptest.NewRecorder()
	h.ServeHTTP(recSQLi, reqSQLi)
	if recSQLi.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for SQLi probe, got %d", recSQLi.Code)
	}

	// 3. XSS in query string blocked with 403.
	reqXSS := httptest.NewRequest("GET", "/?q=%3Csvg%20onload=alert(1)%3E", nil)
	reqXSS.RemoteAddr = "198.51.100.21:11111"
	recXSS := httptest.NewRecorder()
	h.ServeHTTP(recXSS, reqXSS)
	if recXSS.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for XSS probe, got %d", recXSS.Code)
	}

	// 4. Honeypot & path traversal probes blocked with 403.
	for _, p := range []string{"/.env", "/../../etc/passwd"} {
		req := httptest.NewRequest("GET", p, nil)
		req.RemoteAddr = "198.51.100.22:22222"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for probe %s, got %d", p, rec.Code)
		}
	}

	// 5. Malicious scanner UA blocked with 403 and triggers auto-ban for subsequent clean request.
	reqScan := httptest.NewRequest("GET", "/", nil)
	reqScan.RemoteAddr = "198.51.100.30:33333"
	reqScan.Header.Set("User-Agent", "sqlmap/1.8")
	recScan := httptest.NewRecorder()
	h.ServeHTTP(recScan, reqScan)
	if recScan.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for sqlmap UA, got %d", recScan.Code)
	}
	reqFollow := httptest.NewRequest("GET", "/", nil)
	reqFollow.RemoteAddr = "198.51.100.30:33334"
	reqFollow.Header.Set("User-Agent", "Mozilla/5.0")
	recFollow := httptest.NewRecorder()
	h.ServeHTTP(recFollow, reqFollow)
	if recFollow.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for auto-banned scanner IP, got %d", recFollow.Code)
	}

	// 6. Dangerous HTTP method TRACE blocked with 405.
	reqTrace := httptest.NewRequest("TRACE", "/", nil)
	reqTrace.RemoteAddr = "198.51.100.40:44444"
	recTrace := httptest.NewRecorder()
	h.ServeHTTP(recTrace, reqTrace)
	if recTrace.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for TRACE method, got %d", recTrace.Code)
	}

	// 7. Legitimate admin POST to /api/v1/seclang/analyze containing SecRule syntax is NOT false-blocked.
	slBody := `{"content":"SecRuleEngine On\nSecRule ARGS \"@detectSQLi\" \"id:942100,phase:2,deny,status:403\""}`
	reqSL := httptest.NewRequest("POST", "/api/v1/seclang/analyze", strings.NewReader(slBody))
	reqSL.RemoteAddr = "198.51.100.50:55555"
	reqSL.Header.Set("Content-Type", "application/json")
	reqSL.SetBasicAuth(rt.cfg.Admin.User, "test-admin-password-123")
	recSL := httptest.NewRecorder()
	h.ServeHTTP(recSL, reqSL)
	if recSL.Code != http.StatusOK {
		t.Fatalf("expected 200 for legitimate seclang/analyze, got %d body=%s", recSL.Code, recSL.Body.String())
	}

	// 8. GET /api/v1/system/console-shield reports accurate counters.
	reqStat := httptest.NewRequest("GET", "/api/v1/system/console-shield", nil)
	reqStat.RemoteAddr = "198.51.100.50:55556"
	reqStat.SetBasicAuth(rt.cfg.Admin.User, "test-admin-password-123")
	recStat := httptest.NewRecorder()
	h.ServeHTTP(recStat, reqStat)
	if recStat.Code != http.StatusOK {
		t.Fatalf("expected 200 for console-shield stats, got %d body=%s", recStat.Code, recStat.Body.String())
	}
	var resp struct {
		Data struct {
			Enabled         bool  `json:"enabled"`
			BlockedTotal    int64 `json:"blocked_total"`
			BlockedSemantic int64 `json:"blocked_semantic"`
			BlockedScanner  int64 `json:"blocked_scanner"`
			BlockedMethod   int64 `json:"blocked_method"`
			ActiveBans      int   `json:"active_bans"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recStat.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.Data.Enabled || resp.Data.BlockedTotal < 6 || resp.Data.BlockedSemantic < 2 || resp.Data.BlockedScanner < 3 || resp.Data.BlockedMethod < 1 || resp.Data.ActiveBans < 3 {
		t.Fatalf("unexpected console-shield counters: %+v", resp.Data)
	}
}

func TestConfigExportRedactsAllSecretsAndDiagnoseBlocksMetadata(t *testing.T) {
	s, rt := newTestAdminServer(t)
	h := s.Handler()

	// Seed sensitive ConsoleUser hash & NotifyChannels webhook secret
	rt.cfg.ConsoleUsers = append(rt.cfg.ConsoleUsers, config.ConsoleUser{
		ID: "u1", Username: "subops", PasswordHash: "$2a$10$secretbcryptvalue", GroupID: "grp_ops", Enabled: true,
	})
	rt.cfg.Sites[0].Upstream = "http://169.254.169.254/latest/meta-data/"

	reqExp := httptest.NewRequest("GET", "/api/v1/system/config-export", nil)
	reqExp.RemoteAddr = "127.0.0.1:50001"
	reqExp.SetBasicAuth(rt.cfg.Admin.User, "test-admin-password-123")
	recExp := httptest.NewRecorder()
	h.ServeHTTP(recExp, reqExp)
	if recExp.Code != http.StatusOK {
		t.Fatalf("config-export failed: %d", recExp.Code)
	}
	if strings.Contains(recExp.Body.String(), "secretbcryptvalue") {
		t.Fatalf("SECURITY: ConsoleUser password_hash leaked in config-export!")
	}

	reqDiag := httptest.NewRequest("POST", "/api/v1/sites/"+rt.cfg.Sites[0].ID+"/diagnose", strings.NewReader("{}"))
	reqDiag.RemoteAddr = "127.0.0.1:50002"
	reqDiag.Header.Set("Content-Type", "application/json")
	reqDiag.SetBasicAuth(rt.cfg.Admin.User, "test-admin-password-123")
	recDiag := httptest.NewRecorder()
	h.ServeHTTP(recDiag, reqDiag)
	if recDiag.Code != http.StatusOK || !strings.Contains(recDiag.Body.String(), "禁止诊断云元数据") {
		t.Fatalf("expected metadata SSRF block in diagnose, got %d %s", recDiag.Code, recDiag.Body.String())
	}
}

func TestConsoleSelfDefenseFeedHubLoginNotFalseBlocked(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/feodo", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("198.51.100.99\n"))
	})
	mux.HandleFunc("/et", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(
			"alert http any any -> $HOME_NET any (msg:\"ET FortiWeb SQLi\"; http.uri; content:\"/api/v\"; http.header; content:\"Authorization\"; pcre:\"/\\x27/R\"; sid:2063427;)\n" +
				"alert http any any -> $HOME_NET any (msg:\"ET FortiClient SQLi\"; http.uri; content:\"/api/v1/\"; pcre:\"/^auth/R\"; http.header; content:\"Site\"; sid:2068447;)\n" +
				"alert http any any -> any any (msg:\"ET Backdoor\"; http.uri; content:\"/wp-evil-backdoor\"; sid:2099999;)\n",
		))
	})
	feedSrv := httptest.NewServer(mux)
	defer feedSrv.Close()

	hub := feedhub.NewHub(t.TempDir(), feedSrv.Client())
	defer hub.Close()
	hub.SetSources([]feedhub.FeedSource{
		{ID: "feodo", Name: "Feodo", Kind: "ip_set", URL: feedSrv.URL + "/feodo", Enabled: true, IntervalMin: 60},
		{ID: "et-open-http", Name: "ET Open", Kind: "suricata_http", URL: feedSrv.URL + "/et", Enabled: true, IntervalMin: 60},
	})
	hub.UpdateConfig(feedhub.Config{AutoUpdate: false, MergeAction: "observe"}, nil)
	if n := hub.SyncAll(context.Background()); n != 2 {
		t.Fatalf("expected 2 feeds synced, got %d", n)
	}

	s, rt := newTestAdminServer(t)
	rt.feedHub = hub
	h := s.Handler()

	// 1. Clean public IP logging into /api/v1/auth/me must NOT be false-blocked even when MergeAction=block.
	hub.UpdateConfig(feedhub.Config{AutoUpdate: false, MergeAction: "block"}, nil)
	reqClean := httptest.NewRequest("GET", "/api/v1/auth/me", nil)
	reqClean.RemoteAddr = "203.0.113.10:54321"
	reqClean.SetBasicAuth(rt.cfg.Admin.User, "test-admin-password-123")
	recClean := httptest.NewRecorder()
	h.ServeHTTP(recClean, reqClean)
	if recClean.Code != http.StatusOK {
		t.Fatalf("expected 200 for clean public IP on /api/v1/auth/me, got %d body=%s", recClean.Code, recClean.Body.String())
	}

	// 2. Threat-intel IP in observe mode (default) must NOT block console login.
	hub.UpdateConfig(feedhub.Config{AutoUpdate: false, MergeAction: "observe"}, nil)
	reqObs := httptest.NewRequest("GET", "/api/v1/auth/me", nil)
	reqObs.RemoteAddr = "198.51.100.99:54322"
	reqObs.SetBasicAuth(rt.cfg.Admin.User, "test-admin-password-123")
	recObs := httptest.NewRecorder()
	h.ServeHTTP(recObs, reqObs)
	if recObs.Code != http.StatusOK {
		t.Fatalf("expected 200 in FeedHub observe mode, got %d body=%s", recObs.Code, recObs.Body.String())
	}

	// 3. Threat-intel IP in block mode IS blocked with feedID reported.
	hub.UpdateConfig(feedhub.Config{AutoUpdate: false, MergeAction: "block"}, nil)
	reqBlk := httptest.NewRequest("GET", "/api/v1/auth/me", nil)
	reqBlk.RemoteAddr = "198.51.100.99:54323"
	reqBlk.SetBasicAuth(rt.cfg.Admin.User, "test-admin-password-123")
	recBlk := httptest.NewRecorder()
	h.ServeHTTP(recBlk, reqBlk)
	if recBlk.Code != http.StatusForbidden || !strings.Contains(recBlk.Body.String(), "feodo") {
		t.Fatalf("expected 403 mentioning feodo in block mode, got %d body=%s", recBlk.Code, recBlk.Body.String())
	}

	// 4. Explicitly allowlisted ManagementAllowedCIDR IP bypasses threat-intel block.
	rt.cfg.Admin.ManagementAllowedCIDR = []string{"198.51.100.99/32"}
	reqWL := httptest.NewRequest("GET", "/api/v1/auth/me", nil)
	reqWL.RemoteAddr = "198.51.100.99:54324"
	reqWL.SetBasicAuth(rt.cfg.Admin.User, "test-admin-password-123")
	recWL := httptest.NewRecorder()
	h.ServeHTTP(recWL, reqWL)
	if recWL.Code != http.StatusOK {
		t.Fatalf("expected 200 for IP in ManagementAllowedCIDR, got %d body=%s", recWL.Code, recWL.Body.String())
	}
}
