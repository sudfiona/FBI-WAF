package replay

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"fbiwaf/internal/config"
)

func TestReplaySingleUseGraceWindowAndHashOnlyStorage(t *testing.T) {
	now := time.Date(2026, 12, 24, 14, 0, 0, 0, time.UTC)
	g := New("s1", config.ReplayProtectionConfig{
		Enabled:       true,
		Methods:       []string{"POST"},
		NonceTTLSec:   60,
		GraceWindowMs: 2000,
		CompatMode:    "observe",
	})
	g.SetClock(func() time.Time { return now })

	binding := "s1|sid-123"
	raw := g.Issue(binding)
	if raw == "" {
		t.Fatalf("expected non-empty nonce")
	}

	// Verify raw nonce is NEVER stored as key in memory (17C.4.4).
	g.mu.Lock()
	if _, existsRaw := g.store[raw]; existsRaw {
		g.mu.Unlock()
		t.Fatalf("raw nonce must never be stored directly in store")
	}
	if len(g.store) != 1 {
		g.mu.Unlock()
		t.Fatalf("expected 1 hashed entry in store, got %d", len(g.store))
	}
	g.mu.Unlock()

	// Wrong binding must be rejected.
	if res := g.Verify("POST", "/pay", "s1|other-sid", raw); res.Verdict != VerdictReplaySuspect {
		t.Fatalf("expected binding mismatch replay verdict, got %+v", res)
	}

	// First legitimate POST succeeds.
	if res := g.Verify("POST", "/pay", binding, raw); res.Verdict != VerdictValid || res.Action != "allow" {
		t.Fatalf("expected first use valid, got %+v", res)
	}

	// Immediate double-click retry within grace window (500ms) is allowed ONCE.
	now = now.Add(500 * time.Millisecond)
	if res := g.Verify("POST", "/pay", binding, raw); res.Verdict != VerdictGraceAllowed || res.Action != "allow" {
		t.Fatalf("expected first retry in grace window allowed, got %+v", res)
	}

	// Second retry even still inside grace window MUST be rejected.
	now = now.Add(200 * time.Millisecond)
	if res := g.Verify("POST", "/pay", binding, raw); res.Verdict != VerdictReplaySuspect || res.Action == "allow" {
		t.Fatalf("expected second retry rejected as replay, got %+v", res)
	}

	// Unprotected method (GET) bypasses.
	if res := g.Verify("GET", "/pay", binding, ""); res.Verdict != VerdictBypass {
		t.Fatalf("expected GET to bypass, got %+v", res)
	}
}

func TestReplayCompatModesAndExpiry(t *testing.T) {
	now := time.Date(2026, 12, 24, 14, 0, 0, 0, time.UTC)
	for _, mode := range []string{"observe", "challenge", "allow"} {
		g := New("s1", config.ReplayProtectionConfig{
			Enabled:       true,
			Methods:       []string{"POST"},
			NonceTTLSec:   10,
			GraceWindowMs: 0,
			CompatMode:    mode,
		})
		g.SetClock(func() time.Time { return now })
		res := g.Verify("POST", "/submit", "s1|b1", "")
		if res.Verdict != VerdictMissing || res.Action != mode {
			t.Fatalf("compat_mode=%s: expected action=%s, got %+v", mode, mode, res)
		}
	}

	g := New("s1", config.ReplayProtectionConfig{
		Enabled:       true,
		Methods:       []string{"POST"},
		NonceTTLSec:   10,
		GraceWindowMs: 0,
		CompatMode:    "observe",
	})
	g.SetClock(func() time.Time { return now })
	nonce := g.Issue("s1|b1")
	now = now.Add(15 * time.Second)
	res := g.Verify("POST", "/submit", "s1|b1", nonce)
	if res.Verdict != VerdictReplaySuspect || res.Action == "allow" {
		t.Fatalf("expected expired nonce rejected, got %+v", res)
	}
}

func TestReplayInjectionAndCacheSkip(t *testing.T) {
	reqStatic := httptest.NewRequest(http.MethodGet, "/assets/app.js", nil)
	if !ShouldSkipResponseInjection(reqStatic, http.Header{}) {
		t.Fatalf("expected static asset to skip injection")
	}
	reqPage := httptest.NewRequest(http.MethodGet, "/checkout", nil)
	hdrCached := http.Header{"Cache-Control": []string{"public, max-age=300"}}
	if !ShouldSkipResponseInjection(reqPage, hdrCached) {
		t.Fatalf("expected cacheable public response to skip injection")
	}
	if ShouldSkipResponseInjection(reqPage, http.Header{"Cache-Control": []string{"no-store"}}) {
		t.Fatalf("expected no-store dynamic page to allow injection")
	}

	html := []byte(`<html><body><form method="post" action="/pay"><button>Pay</button></form></body></html>`)
	out, changed := InjectHTML(html, "nonce-xyz", "auto")
	if !changed {
		t.Fatalf("expected HTML injection in auto mode")
	}
	s := string(out)
	if !strings.Contains(s, `name="_fbi_nonce" value="nonce-xyz"`) {
		t.Fatalf("expected hidden _fbi_nonce input, got %s", s)
	}
	if !strings.Contains(s, HeaderName) {
		t.Fatalf("expected inline fetch/XHR nonce script in auto mode")
	}

	outHeaderOnly, changedHeader := InjectHTML(html, "nonce-xyz", "header_only")
	if changedHeader || string(outHeaderOnly) != string(html) {
		t.Fatalf("expected no HTML mutation in header_only mode")
	}
}
