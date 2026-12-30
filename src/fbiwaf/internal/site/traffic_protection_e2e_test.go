package site

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
	"fbiwaf/internal/replay"
	"fbiwaf/internal/rules"
	"fbiwaf/internal/waitingroom"
)

func newTrafficProtectionTestRuntime(t *testing.T, upstreamURL string, siteCfg config.Site) *Runtime {
	t.Helper()
	cfg := config.Default()
	cfg.Mode = config.ModeBlock
	cfg.Admin.Secret = "test-secret-for-17c-e2e"
	siteCfg.Upstream = upstreamURL
	cfg.Sites = []config.Site{siteCfg}
	eng := rules.New(rules.Options{Paranoia: 1, InboundThreshold: 5, OutboundThreshold: 4})
	logger, err := audit.New("", 64, 0, false)
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	return New(cfg, eng, logger)
}

func TestE2EWaitingRoomRunsAfterVerdictAndPollIsExempt(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<html><body>OK</body></html>"))
	}))
	defer upstream.Close()

	rt := newTrafficProtectionTestRuntime(t, upstream.URL, config.Site{
		ID:      "shop",
		Name:    "shop",
		Domains: []string{"shop.example.test"},
		Mode:    config.ModeBlock,
		WaitingRoom: &config.WaitingRoomConfig{
			Enabled:              true,
			MaxActiveSessions:    2,
			ActiveTimeoutSec:     60,
			MaxQueueSize:         10,
			MaxWaitSec:           300,
			PerIPMaxSessions:     5,
			QueuePollIntervalSec: 2,
		},
		RateLimit: &config.RateLimitConfig{
			Enabled: true,
			Rules: []config.RateLimitRule{
				{
					Name:         "block-fast",
					Enabled:      true,
					PathMatch:    "prefix",
					PathPattern:  "/blocked",
					Dimension:    "ip+path",
					WindowSec:    60,
					Threshold:    1,
					Action:       "block",
					ActionTTLSec: 60,
				},
			},
		},
	})

	// 1. First request to /blocked passes and occupies 1 active slot (AdmittedTotal=1).
	reqBlock1 := httptest.NewRequest(http.MethodGet, "http://shop.example.test/blocked", nil)
	reqBlock1.RemoteAddr = "198.51.100.99:12345"
	rec1 := httptest.NewRecorder()
	rt.ServeHTTP(rec1, reqBlock1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("first request expected 200, got %d", rec1.Code)
	}

	// Second request to /blocked is blocked by 17C.3 rate limit BEFORE waiting room (17C.2.4):
	// it must NOT enter the queue (QueuedCount must remain 0).
	reqBlock2 := httptest.NewRequest(http.MethodGet, "http://shop.example.test/blocked", nil)
	reqBlock2.RemoteAddr = "198.51.100.99:12346"
	rec2 := httptest.NewRecorder()
	rt.ServeHTTP(rec2, reqBlock2)
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("second request to /blocked expected 403, got %d", rec2.Code)
	}
	st, ok := rt.WaitingRoomStats("shop")
	if !ok || st.ActiveCount != 1 || st.QueuedCount != 0 || st.QueuedTotal != 0 {
		t.Fatalf("blocked request must NOT occupy waiting room slots or queue: %+v", st)
	}

	// 2. User A occupies the only active slot.
	reqA := httptest.NewRequest(http.MethodGet, "http://shop.example.test/sale", nil)
	reqA.RemoteAddr = "203.0.113.1:1000"
	recA := httptest.NewRecorder()
	rt.ServeHTTP(recA, reqA)
	if recA.Code != http.StatusOK {
		t.Fatalf("user A expected 200, got %d", recA.Code)
	}

	// 3. User B (JSON API client) is queued with 429 and signed cookie.
	reqB := httptest.NewRequest(http.MethodGet, "http://shop.example.test/sale", nil)
	reqB.RemoteAddr = "203.0.113.2:1000"
	reqB.Header.Set("Accept", "application/json")
	recB := httptest.NewRecorder()
	rt.ServeHTTP(recB, reqB)
	if recB.Code != http.StatusTooManyRequests {
		t.Fatalf("user B API expected 429, got %d", recB.Code)
	}
	var bCookie *http.Cookie
	for _, c := range recB.Result().Cookies() {
		if c.Name == "fbi_wr_session" {
			bCookie = c
		}
	}
	if bCookie == nil {
		t.Fatalf("expected fbi_wr_session cookie for queued user B")
	}

	// 4. Polling /__fbi_wr/status many times is exempt from waiting room & rate limit.
	for i := 0; i < 5; i++ {
		reqPoll := httptest.NewRequest(http.MethodGet, "http://shop.example.test"+waitingroom.StatusPath, nil)
		reqPoll.RemoteAddr = "203.0.113.2:2000"
		reqPoll.AddCookie(bCookie)
		recPoll := httptest.NewRecorder()
		rt.ServeHTTP(recPoll, reqPoll)
		if recPoll.Code != http.StatusOK {
			t.Fatalf("poll %d expected 200, got %d", i, recPoll.Code)
		}
		var payload map[string]any
		if err := json.Unmarshal(recPoll.Body.Bytes(), &payload); err != nil {
			t.Fatalf("poll JSON decode failed: %v", err)
		}
		if payload["status"] != "queued" {
			t.Fatalf("expected poll status=queued, got %v", payload)
		}
	}
}

func TestE2EReplayProtectionInjectAndEnforce(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/static/app.js" {
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte("console.log('ok');"))
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(`<html><body><form method="POST" action="/order"><button>Buy</button></form></body></html>`))
	}))
	defer upstream.Close()

	rt := newTrafficProtectionTestRuntime(t, upstream.URL, config.Site{
		ID:      "pay",
		Name:    "pay",
		Domains: []string{"pay.example.test"},
		Mode:    config.ModeBlock,
		ReplayProtection: &config.ReplayProtectionConfig{
			Enabled:       true,
			Methods:       []string{"POST"},
			NonceTTLSec:   60,
			GraceWindowMs: 0,
			CompatMode:    "observe",
			InjectMode:    "auto",
		},
	})

	// 1. Static asset must NOT receive X-FBI-Nonce.
	reqStatic := httptest.NewRequest(http.MethodGet, "http://pay.example.test/static/app.js", nil)
	reqStatic.RemoteAddr = "198.51.100.5:1000"
	recStatic := httptest.NewRecorder()
	rt.ServeHTTP(recStatic, reqStatic)
	if recStatic.Header().Get(replay.HeaderName) != "" {
		t.Fatalf("static asset should not receive replay nonce header")
	}

	// 2. Dynamic HTML GET receives X-FBI-Nonce header + injected form field.
	reqGet := httptest.NewRequest(http.MethodGet, "http://pay.example.test/checkout", nil)
	reqGet.RemoteAddr = "198.51.100.5:1001"
	reqGet.Header.Set("User-Agent", "TestBrowser/1.0")
	recGet := httptest.NewRecorder()
	rt.ServeHTTP(recGet, reqGet)
	if recGet.Code != http.StatusOK {
		t.Fatalf("GET /checkout expected 200, got %d", recGet.Code)
	}
	nonce := recGet.Header().Get(replay.HeaderName)
	if nonce == "" {
		t.Fatalf("expected X-FBI-Nonce header on dynamic GET response")
	}
	if !strings.Contains(recGet.Body.String(), `name="_fbi_nonce" value="`+nonce+`"`) {
		t.Fatalf("expected injected _fbi_nonce form input in HTML body")
	}

	// 3. First POST with valid nonce succeeds (200).
	reqPost1 := httptest.NewRequest(http.MethodPost, "http://pay.example.test/order", strings.NewReader("item=1"))
	reqPost1.RemoteAddr = "198.51.100.5:1002"
	reqPost1.Header.Set("User-Agent", "TestBrowser/1.0")
	reqPost1.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqPost1.Header.Set(replay.HeaderName, nonce)
	recPost1 := httptest.NewRecorder()
	rt.ServeHTTP(recPost1, reqPost1)
	if recPost1.Code != http.StatusOK {
		t.Fatalf("first POST with valid nonce expected 200, got %d", recPost1.Code)
	}

	// 4. Replayed POST with the same nonce is challenged or blocked (not 200).
	reqPost2 := httptest.NewRequest(http.MethodPost, "http://pay.example.test/order", strings.NewReader("item=1"))
	reqPost2.RemoteAddr = "198.51.100.5:1003"
	reqPost2.Header.Set("User-Agent", "TestBrowser/1.0")
	reqPost2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqPost2.Header.Set(replay.HeaderName, nonce)
	recPost2 := httptest.NewRecorder()
	rt.ServeHTTP(recPost2, reqPost2)
	if recPost2.Code != http.StatusForbidden && recPost2.Code != http.StatusTooManyRequests {
		t.Fatalf("replayed POST expected 403 or 429, got %d", recPost2.Code)
	}
}
