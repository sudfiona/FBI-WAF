package bot

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestBotRiskScoringAndExemption(t *testing.T) {
	eng := NewRiskEngine(RiskPolicy{
		Enabled:        true,
		ChallengeScore: 50,
		BlockScore:     80,
	})

	// 1. Real modern Chrome browser over HTTPS passes with score 0
	realReq := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	realReq.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36")
	realReq.Header.Set("Accept", "text/html,application/xhtml+xml")
	realReq.Header.Set("Accept-Language", "zh-CN,zh;q=0.9")
	realReq.Header.Set("Accept-Encoding", "gzip, deflate, br")
	realReq.Header.Set("Sec-Fetch-Mode", "navigate")
	if res := eng.EvaluateRisk(realReq, false, false); res.Score != 0 || res.Action != "allow" {
		t.Fatalf("real browser should pass cleanly, got %+v", res)
	}

	// 2. Headless Playwright/Puppeteer browser missing headers triggers block
	botReq := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	botReq.Header.Set("User-Agent", "Mozilla/5.0 HeadlessChrome/131.0.0.0")
	if res := eng.EvaluateRisk(botReq, false, false); res.Action == "allow" || res.Score < 60 {
		t.Fatalf("headless bot should score high, got %+v", res)
	}

	// 3. Verified human clearance bypasses bot risk penalty
	if res := eng.EvaluateRisk(botReq, true, false); res.Action != "allow" {
		t.Fatalf("verified human should pass, got %+v", res)
	}
}

func TestATOPasswordSprayAndCredentialStuffing(t *testing.T) {
	eng := NewRiskEngine(RiskPolicy{
		ATOEnabled:         true,
		SprayAccountsPerIP: 3,
		StuffIPsPerAccount: 3,
	})
	now := time.Now()

	// 1. Password spraying: 1 IP tries 3 distinct accounts
	sprayIP := netip.MustParseAddr("198.51.100.77")
	_ = eng.CheckLoginAttempt(sprayIP, "alice@example.com", now)
	_ = eng.CheckLoginAttempt(sprayIP, "bob@example.com", now)
	rSpray := eng.CheckLoginAttempt(sprayIP, "carol@example.com", now)
	if !rSpray.Triggered || rSpray.Kind != "password_spray" {
		t.Fatalf("expected password_spray triggered, got %+v", rSpray)
	}

	// 2. Distributed credential stuffing: 3 distinct IPs target 1 account
	_ = eng.CheckLoginAttempt(netip.MustParseAddr("203.0.113.1"), "vip@example.com", now)
	_ = eng.CheckLoginAttempt(netip.MustParseAddr("203.0.113.2"), "vip@example.com", now)
	rStuff := eng.CheckLoginAttempt(netip.MustParseAddr("203.0.113.3"), "vip@example.com", now)
	if !rStuff.Triggered || rStuff.Kind != "credential_stuffing" {
		t.Fatalf("expected credential_stuffing triggered, got %+v", rStuff)
	}
}
