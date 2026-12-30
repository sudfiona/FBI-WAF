package site

import (
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
	"fbiwaf/internal/rules"
)

func TestLinkCryptOpenRedirectBlockedAndSignedAllowed(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, `<a href="https://trusted.example/docs">docs</a>`)
	}))
	defer origin.Close()

	logger, err := audit.New(filepath.Join(t.TempDir(), "audit"), 1, 100, false)
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()

	cfg := &config.Config{
		Mode:  config.ModeBlock,
		Admin: config.Admin{Secret: "test-hmac-secret-32bytes-minimum"},
		Rules: config.RuleSet{BodyLimit: 4096},
		Sites: []config.Site{
			{ID: "plain", Name: "Plain", Domains: []string{"plain.local"}, Upstream: origin.URL, Mode: config.ModeBlock, LinkCrypt: false},
			{ID: "crypt", Name: "Crypt", Domains: []string{"crypt.local"}, Upstream: origin.URL, Mode: config.ModeBlock, LinkCrypt: true},
		},
	}
	rt := New(cfg, rules.New(rules.Options{}), logger)
	defer rt.Close()

	evilRaw := base64.RawURLEncoding.EncodeToString([]byte("https://evil.attacker.example/phish"))

	// 1. When LinkCrypt is OFF, /.fbiwaf/go/ must return 404 (never open-redirect).
	w1 := httptest.NewRecorder()
	rt.ServeHTTP(w1, httptest.NewRequest("GET", "http://plain.local/.fbiwaf/go/"+evilRaw, nil))
	if w1.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when LinkCrypt disabled, got %d (loc=%q)", w1.Code, w1.Header().Get("Location"))
	}

	// 2. When LinkCrypt is ON, unsigned /.fbiwaf/go/<base64> must return 400 (never open-redirect).
	w2 := httptest.NewRecorder()
	rt.ServeHTTP(w2, httptest.NewRequest("GET", "http://crypt.local/.fbiwaf/go/"+evilRaw, nil))
	if w2.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unsigned LinkCrypt target, got %d (loc=%q)", w2.Code, w2.Header().Get("Location"))
	}

	// 3. Real HTML rewritten by LinkCrypt produces a valid HMAC-signed redirect that works.
	w3 := httptest.NewRecorder()
	rt.ServeHTTP(w3, httptest.NewRequest("GET", "http://crypt.local/", nil))
	body := w3.Body.String()
	idx := strings.Index(body, "/.fbiwaf/go/")
	if idx < 0 {
		t.Fatalf("expected rewritten signed link in body, got %q", body)
	}
	rest := body[idx:]
	end := strings.IndexByte(rest, '"')
	signedPath := rest[:end]

	w4 := httptest.NewRecorder()
	rt.ServeHTTP(w4, httptest.NewRequest("GET", "http://crypt.local"+signedPath, nil))
	if w4.Code != http.StatusFound || w4.Header().Get("Location") != "https://trusted.example/docs" {
		t.Fatalf("expected 302 to trusted.example/docs, got %d loc=%q", w4.Code, w4.Header().Get("Location"))
	}

	// 4. Tampering one character of the signature must fail with 400.
	tampered := signedPath[:len("/.fbiwaf/go/")] + "0" + signedPath[len("/.fbiwaf/go/")+1:]
	if tampered == signedPath {
		tampered = signedPath[:len("/.fbiwaf/go/")] + "1" + signedPath[len("/.fbiwaf/go/")+1:]
	}
	w5 := httptest.NewRecorder()
	rt.ServeHTTP(w5, httptest.NewRequest("GET", "http://crypt.local"+tampered, nil))
	if w5.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for tampered LinkCrypt signature, got %d", w5.Code)
	}
}

func TestEnterpriseAntiCCEndToEnd(t *testing.T) {
	slowRelease := make(chan struct{})
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/slow":
			<-slowRelease
			_, _ = io.WriteString(w, "slow-ok")
		default:
			if strings.HasPrefix(r.URL.Path, "/missing") {
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, "not found")
				return
			}
			_, _ = io.WriteString(w, "ok")
		}
	}))
	defer origin.Close()

	logger, err := audit.New(filepath.Join(t.TempDir(), "audit"), 1, 200, false)
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()

	cfg := &config.Config{
		Mode:  config.ModeBlock,
		Admin: config.Admin{Secret: "cc-e2e-enterprise-secret-key"},
		Rules: config.RuleSet{BodyLimit: 4096},
		Sites: []config.Site{
			{
				ID:       "cc-site",
				Name:     "CC-Site",
				Domains:  []string{"cc.local"},
				Upstream: origin.URL,
				Mode:     config.ModeBlock,
				CC: config.CC{
					Enabled:             true,
					RPS:                 100,
					Burst:               100,
					AutoBanSec:          60,
					Challenge:           false,
					MaxConnsPerIP:       1,
					ErrorFloodThreshold: 2,
					HotURIRPS:           2,
					StaticBypass:        true,
				},
			},
		},
	}
	rt := New(cfg, rules.New(rules.Options{}), logger)
	defer rt.Close()

	// 1. Slowloris concurrent connection cap (MaxConnsPerIP=1)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		w := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "http://cc.local/slow", nil)
		req.RemoteAddr = "198.51.100.1:12345"
		rt.ServeHTTP(w, req)
	}()
	time.Sleep(40 * time.Millisecond)
	wBusy := httptest.NewRecorder()
	reqBusy := httptest.NewRequest("GET", "http://cc.local/", nil)
	reqBusy.RemoteAddr = "198.51.100.1:12346"
	rt.ServeHTTP(wBusy, reqBusy)
	close(slowRelease)
	wg.Wait()
	if wBusy.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on concurrent Slowloris overflow, got %d", wBusy.Code)
	}

	// 2. Static asset bypass allows bursts of .js/.css without triggering Hot-URI limit.
	for i := 0; i < 6; i++ {
		w := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "http://cc.local/static/app.js", nil)
		req.RemoteAddr = "198.51.100.2:10000"
		rt.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("static asset %d should bypass CC rate limits, got %d", i+1, w.Code)
		}
	}

	// 3. Hot-URI cache-busting detection (ignores random query strings)
	for i := 0; i < 2; i++ {
		w := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "http://cc.local/search?q=rand"+string(rune('a'+i)), nil)
		req.RemoteAddr = "198.51.100.3:10000"
		rt.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("hot-uri warmup %d expected 200, got %d", i+1, w.Code)
		}
	}
	wHot := httptest.NewRecorder()
	reqHot := httptest.NewRequest("GET", "http://cc.local/search?q=randz", nil)
	reqHot.RemoteAddr = "198.51.100.3:10001"
	rt.ServeHTTP(wHot, reqHot)
	if wHot.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on hot-URI cache-busting flood, got %d", wHot.Code)
	}

	// 4. 404 scanner error-flood auto-ban (distinct scanned URLs)
	for i := 0; i < 3; i++ {
		w := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "http://cc.local/missing-"+string(rune('a'+i)), nil)
		req.RemoteAddr = "198.51.100.4:10000"
		rt.ServeHTTP(w, req)
	}
	wBanned := httptest.NewRecorder()
	reqBanned := httptest.NewRequest("GET", "http://cc.local/", nil)
	reqBanned.RemoteAddr = "198.51.100.4:10001"
	rt.ServeHTTP(wBanned, reqBanned)
	if wBanned.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after 404 scanner flood auto-ban, got %d", wBanned.Code)
	}
}

func BenchmarkPickSiteLockFreeParallel(b *testing.B) {
	logger, err := audit.New(filepath.Join(b.TempDir(), "audit"), 1, 100, false)
	if err != nil {
		b.Fatal(err)
	}
	defer logger.Close()
	cfg := &config.Config{
		Mode:  config.ModeBlock,
		Admin: config.Admin{Secret: "bench-secret-key-1234567890123456"},
		Sites: []config.Site{
			{ID: "s1", Name: "S1", Domains: []string{"api.example.com", "www.example.com"}, Upstream: "http://127.0.0.1:8080"},
			{ID: "s2", Name: "S2", Domains: []string{"*.cdn.example.com"}, Upstream: "http://127.0.0.1:8081"},
			{ID: "s3", Name: "S3", Domains: []string{"*"}, Upstream: "http://127.0.0.1:8082"},
		},
	}
	rt := New(cfg, rules.New(rules.Options{}), logger)
	defer rt.Close()

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if s := rt.PickSite("api.example.com:443"); s == nil {
				b.Fatal("nil site")
			}
		}
	})
}
