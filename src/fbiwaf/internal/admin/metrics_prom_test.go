package admin

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
	"fbiwaf/internal/replay"
	"fbiwaf/internal/rules"
	"fbiwaf/internal/site"
)

func TestPrometheusMetricsAuthAndTrafficProtectionExport(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(`<html><body><form method="POST" action="/pay"><button>Pay</button></form></body></html>`))
	}))
	defer upstream.Close()

	t.Setenv("FBIWAF_DATA_DIR", t.TempDir())
	aud, err := audit.New(t.TempDir(), 1, 100, false)
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	t.Cleanup(func() { _ = aud.Close() })

	c := config.Default()
	c.Admin.User = "admin"
	c.Admin.Password = "metrics-test-pass-123"
	c.Admin.APIToken = strings.Repeat("metrics-api-token-", 3)
	c.Admin.AllowPlain = true
	c.Sites = []config.Site{
		{ID: "stable-id", Name: "alias-name", Upstream: upstream.URL, Domains: []string{"demo.test"}},
	}
	rt := site.New(c, rules.New(rules.Options{}), aud)
	t.Cleanup(rt.Fusion().Close)
	s := New(rt, c, filepath.Join(t.TempDir(), "config.json"))
	t.Cleanup(s.Close)

	siteID := c.Sites[0].ID
	tok := c.Admin.APIToken

	// Configure upstream + 17C.2 Waiting Room + 17C.3 Rate Limit + 17C.4 Replay Protection.
	cfg := rt.Config()
	cfg.Mode = config.ModeBlock
	cfg.Sites[0].Upstream = upstream.URL
	cfg.Sites[0].Mode = config.ModeBlock
	cfg.Sites[0].WaitingRoom = &config.WaitingRoomConfig{
		Enabled:              true,
		MaxActiveSessions:    1,
		ActiveTimeoutSec:     60,
		MaxQueueSize:         10,
		MaxWaitSec:           300,
		PerIPMaxSessions:     5,
		QueuePollIntervalSec: 3,
	}
	cfg.Sites[0].RateLimit = &config.RateLimitConfig{
		Enabled: true,
		Rules: []config.RateLimitRule{
			{
				Name:         "api-ban",
				Enabled:      true,
				PathMatch:    "prefix",
				PathPattern:  "/limited",
				Dimension:    "ip+path",
				WindowSec:    60,
				Threshold:    1,
				Action:       "ban",
				ActionTTLSec: 120,
			},
		},
	}
	cfg.Sites[0].ReplayProtection = &config.ReplayProtectionConfig{
		Enabled:       true,
		Methods:       []string{"POST"},
		NonceTTLSec:   60,
		GraceWindowMs: 0,
		CompatMode:    "observe",
		InjectMode:    "auto",
	}
	cfg.RateLimit = &config.RateLimitConfig{
		Enabled: true,
		Rules: []config.RateLimitRule{
			{
				Name:         "global-obs",
				Enabled:      true,
				Dimension:    "ip",
				WindowSec:    60,
				Threshold:    1000,
				Action:       "observe",
				ActionTTLSec: 60,
			},
		},
	}
	if err := rt.ReloadChecked(cfg); err != nil {
		t.Fatalf("ReloadChecked: %v", err)
	}

	// 1. Unauthenticated GET /metrics -> 401; POST /metrics -> 405.
	h := s.Handler()
	recUnauth := httptest.NewRecorder()
	reqUnauth := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	reqUnauth.RemoteAddr = "127.0.0.1:10000"
	h.ServeHTTP(recUnauth, reqUnauth)
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated /metrics, got %d", recUnauth.Code)
	}

	recPost := httptest.NewRecorder()
	reqPost := httptest.NewRequest(http.MethodPost, "/metrics", nil)
	reqPost.RemoteAddr = "127.0.0.1:10001"
	reqPost.Header.Set("Authorization", "Bearer "+tok)
	h.ServeHTTP(recPost, reqPost)
	if recPost.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for POST /metrics, got %d", recPost.Code)
	}

	// 2. Drive real traffic through gateway to populate 17C.2 / 17C.3 / 17C.4 metrics.
	host := cfg.Sites[0].Domains[0]
	// User 1 GET /limited -> admitted to waiting room + issued replay nonce.
	r1 := httptest.NewRequest(http.MethodGet, "http://"+host+"/limited", nil)
	r1.RemoteAddr = "198.51.100.10:1000"
	r1.Header.Set("User-Agent", "PromTest/1.0")
	w1 := httptest.NewRecorder()
	rt.ServeHTTP(w1, r1)
	if w1.Code != http.StatusOK {
		t.Fatalf("user 1 GET expected 200, got %d", w1.Code)
	}
	nonce := w1.Header().Get(replay.HeaderName)
	if nonce == "" {
		t.Fatalf("expected replay nonce issued")
	}

	// User 1 second GET /limited -> triggers 17C.3 ban.
	r2 := httptest.NewRequest(http.MethodGet, "http://"+host+"/limited", nil)
	r2.RemoteAddr = "198.51.100.10:1001"
	w2 := httptest.NewRecorder()
	rt.ServeHTTP(w2, r2)
	if w2.Code != http.StatusTooManyRequests {
		t.Fatalf("user 1 second GET expected 429 ban, got %d", w2.Code)
	}

	// User 2 GET /home -> queued in waiting room (since max_active_sessions=1 is occupied by User 1).
	r3 := httptest.NewRequest(http.MethodGet, "http://"+host+"/home", nil)
	r3.RemoteAddr = "198.51.100.20:1000"
	r3.Header.Set("Accept", "application/json")
	w3 := httptest.NewRecorder()
	rt.ServeHTTP(w3, r3)
	if w3.Code != http.StatusTooManyRequests {
		t.Fatalf("user 2 GET expected 429 queued, got %d", w3.Code)
	}

	// User 1 POST /pay (with User 1's waiting room session cookie; ban key is ip+path for /limited, so /pay passes).
	// First POST consumes nonce; second POST replays nonce.
	wrCookies := w1.Result().Cookies()
	for i := 0; i < 2; i++ {
		rp := httptest.NewRequest(http.MethodPost, "http://"+host+"/pay", strings.NewReader("a=1"))
		rp.RemoteAddr = "198.51.100.10:2000"
		rp.Header.Set("User-Agent", "PromTest/1.0")
		rp.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rp.Header.Set(replay.HeaderName, nonce)
		for _, ck := range wrCookies {
			rp.AddCookie(ck)
		}
		wp := httptest.NewRecorder()
		rt.ServeHTTP(wp, rp)
	}

	// 3. Scrape GET /metrics with Bearer token and verify Prometheus text exposition output.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.RemoteAddr = "127.0.0.1:10002"
	req.Header.Set("Authorization", "Bearer "+tok)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for Bearer /metrics, got %d: %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain; version=0.0.4") {
		t.Fatalf("unexpected Content-Type: %q", ct)
	}
	body := rec.Body.String()
	for _, want := range []string{
		`# TYPE fbiwaf_cc_requests_total counter`,
		`fbiwaf_waiting_room_enabled{site="` + siteID + `"} 1`,
		`fbiwaf_waiting_room_active_sessions{site="` + siteID + `"} 1`,
		`fbiwaf_waiting_room_queued_sessions{site="` + siteID + `"} 1`,
		`fbiwaf_waiting_room_events_total{site="` + siteID + `",event="admitted"} 1`,
		`fbiwaf_waiting_room_events_total{site="` + siteID + `",event="queued"} 1`,
		`fbiwaf_rate_limit_enabled{scope="global",site=""} 1`,
		`fbiwaf_rate_limit_enabled{scope="site",site="` + siteID + `"} 1`,
		`fbiwaf_rate_limit_active_penalties{scope="site",site="` + siteID + `"} 1`,
		`fbiwaf_rate_limit_triggered_total{scope="site",site="` + siteID + `",action="ban"} 1`,
		`fbiwaf_replay_protection_enabled{site="` + siteID + `"} 1`,
		`fbiwaf_replay_protection_events_total{site="` + siteID + `",event="issued"} 2`,
		`fbiwaf_replay_protection_events_total{site="` + siteID + `",event="valid"} 1`,
		`fbiwaf_replay_protection_events_total{site="` + siteID + `",event="replay"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("expected /metrics output to contain %q\n--- full output ---\n%s", want, body)
		}
	}

	// 4. Verify Basic auth + HEAD /metrics returns 200 with empty body and Prometheus Content-Type.
	recHead := httptest.NewRecorder()
	reqHead := httptest.NewRequest(http.MethodHead, "/metrics", nil)
	reqHead.RemoteAddr = "127.0.0.1:10003"
	reqHead.SetBasicAuth(c.Admin.User, c.Admin.Password)
	h.ServeHTTP(recHead, reqHead)
	if recHead.Code != http.StatusOK {
		t.Fatalf("expected 200 for Basic HEAD /metrics, got %d", recHead.Code)
	}
	if ct := recHead.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain; version=0.0.4") {
		t.Fatalf("unexpected HEAD Content-Type: %q", ct)
	}
	if recHead.Body.Len() != 0 {
		t.Fatalf("expected empty body for HEAD /metrics, got %d bytes", recHead.Body.Len())
	}
}
