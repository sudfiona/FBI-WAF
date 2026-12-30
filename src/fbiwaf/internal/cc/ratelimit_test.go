package cc

import (
	"net/netip"
	"testing"
	"time"

	"fbiwaf/internal/config"
)

func TestRateLimiterStaircaseAndHumanTokenBypass(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	rl := NewRateLimiter(config.RateLimitConfig{
		Enabled:       true,
		IPv6PrefixLen: 64,
		MaxBanEntries: 100,
		Rules: []config.RateLimitRule{
			{
				Name:        "login-cc",
				Enabled:     true,
				PathMatch:   "exact",
				PathPattern: "/api/login",
				Dimension:   "ip+path",
				Staircase: []config.RateLimitStep{
					{WindowSec: 60, Threshold: 2, Action: "challenge", ActionTTLSec: 60},
					{WindowSec: 60, Threshold: 4, Action: "ban", ActionTTLSec: 120},
				},
			},
		},
	})
	rl.SetClock(func() time.Time { return now })

	ip := netip.MustParseAddr("203.0.113.10")
	req := RateRequest{SiteID: "s1", IP: ip, Path: "/api/login"}

	// First 2 requests allowed.
	for i := 0; i < 2; i++ {
		if d := rl.Evaluate(req); d.Action != RateActionAllow {
			t.Fatalf("req %d expected allow, got %+v", i+1, d)
		}
	}

	// 3rd request hits step 1 -> challenge.
	d3 := rl.Evaluate(req)
	if d3.Action != RateActionChallenge {
		t.Fatalf("req 3 expected challenge, got %+v", d3)
	}

	// With valid human token, challenge is skipped (17C.3.2), counter still increments to 4.
	reqHuman := req
	reqHuman.HumanTokenValid = true
	d4 := rl.Evaluate(reqHuman)
	if d4.Action != RateActionAllow {
		t.Fatalf("req 4 with valid human token should skip challenge, got %+v", d4)
	}

	// 5th request hits step 2 (threshold=4) -> ban; valid human token must NEVER skip ban!
	d5 := rl.Evaluate(reqHuman)
	if d5.Action != RateActionBan {
		t.Fatalf("req 5 expected ban even with human token, got %+v", d5)
	}

	// Logs recorded & one-click unban restores access.
	logs := rl.ListLogs("s1", "", 20)
	if len(logs) == 0 {
		t.Fatalf("expected rate limit hit logs")
	}
	if removed := rl.UnbanByIP(ip); removed == 0 {
		t.Fatalf("expected UnbanByIP to remove active ban")
	}
	now = now.Add(65 * time.Second)
	if dAfter := rl.Evaluate(req); dAfter.Action != RateActionAllow {
		t.Fatalf("expected allow after unban and window expiry, got %+v", dAfter)
	}
}

func TestRateLimiterIPv6Slash64AggregationAndStrictestAction(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	rl := NewRateLimiter(config.RateLimitConfig{
		Enabled:       true,
		IPv6PrefixLen: 64,
		Rules: []config.RateLimitRule{
			{
				Name:         "global-challenge",
				Enabled:      true,
				Dimension:    "ip",
				WindowSec:    60,
				Threshold:    1,
				Action:       "challenge",
				ActionTTLSec: 60,
			},
			{
				Name:         "url-block",
				Enabled:      true,
				PathMatch:    "prefix",
				PathPattern:  "/api/sms",
				Dimension:    "ip+path",
				WindowSec:    60,
				Threshold:    1,
				Action:       "block",
				ActionTTLSec: 60,
			},
		},
	})
	rl.SetClock(func() time.Time { return now })

	// Two different IPv6 addresses in the same /64 share one counter.
	ipA := netip.MustParseAddr("2001:db8:abcd:1::1")
	ipB := netip.MustParseAddr("2001:db8:abcd:1::2")

	if d := rl.Evaluate(RateRequest{SiteID: "s1", IP: ipA, Path: "/api/sms/send"}); d.Action != RateActionAllow {
		t.Fatalf("first request expected allow, got %+v", d)
	}
	// Second request from same /64 triggers both challenge and block; strictest (block) wins.
	d2 := rl.Evaluate(RateRequest{SiteID: "s1", IP: ipB, Path: "/api/sms/send"})
	if d2.Action != RateActionBlock {
		t.Fatalf("expected strictest action block for /64 sibling, got %+v", d2)
	}
}

func TestRateLimiterBanTableCapNoSilentEviction(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	rl := NewRateLimiter(config.RateLimitConfig{
		Enabled:       true,
		MaxBanEntries: 1,
		Rules: []config.RateLimitRule{
			{
				Name:         "ban-fast",
				Enabled:      true,
				Dimension:    "ip",
				WindowSec:    60,
				Threshold:    1,
				Action:       "ban",
				ActionTTLSec: 300,
			},
		},
	})
	rl.SetClock(func() time.Time { return now })

	ip1 := netip.MustParseAddr("198.51.100.11")
	ip2 := netip.MustParseAddr("198.51.100.12")

	_ = rl.Evaluate(RateRequest{SiteID: "s1", IP: ip1, Path: "/"})
	d1 := rl.Evaluate(RateRequest{SiteID: "s1", IP: ip1, Path: "/"})
	if d1.Action != RateActionBan || d1.BanCapReached {
		t.Fatalf("expected ip1 banned cleanly, got %+v", d1)
	}

	_ = rl.Evaluate(RateRequest{SiteID: "s1", IP: ip2, Path: "/"})
	d2 := rl.Evaluate(RateRequest{SiteID: "s1", IP: ip2, Path: "/"})
	if d2.Action != RateActionBan || !d2.BanCapReached {
		t.Fatalf("expected BanCapReached=true on cap overflow, got %+v", d2)
	}

	// Verify ip1 was NOT silently evicted.
	d1Again := rl.Evaluate(RateRequest{SiteID: "s1", IP: ip1, Path: "/"})
	if d1Again.Action != RateActionBan {
		t.Fatalf("ip1 ban must not be silently evicted, got %+v", d1Again)
	}

	if cleared := rl.UnbanAll(); cleared != 1 {
		t.Fatalf("expected UnbanAll to clear 1 entry, got %d", cleared)
	}
}
