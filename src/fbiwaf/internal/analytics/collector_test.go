package analytics

import (
	"testing"
	"time"
)

func TestAnalyticsCollectorAndShareLink(t *testing.T) {
	c := NewCollector([]byte("analytics-secret-key-1234567890"))
	now := time.Now()
	c.Record(Observation{Time: now, SiteID: "s1", ClientIP: "198.51.100.10", URI: "/home?a=1", UA: "Chrome/120", Status: 200, Action: "pass", UpstreamResp: true})
	c.Record(Observation{Time: now, SiteID: "s1", ClientIP: "198.51.100.20", URI: "/admin", UA: "curl/8.0", Status: 403, Action: "deny", UpstreamResp: false, IsAttack: true})

	snap := c.Snapshot(true)
	if snap.RequestsTotal != 2 || snap.PVTotal != 1 || snap.BlockedTotal != 1 || snap.AttackIPs != 1 || snap.UniqueIPs != 2 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
	if len(snap.TopAttackIPs) != 1 || snap.TopAttackIPs[0].Key != "198.51.100.*" {
		t.Fatalf("expected masked attack IP, got %+v", snap.TopAttackIPs)
	}

	sl := c.CreateShareLink("大屏演示", 24)
	if !c.VerifyShareToken(sl.Token) {
		t.Fatalf("expected valid share token")
	}
	if !c.RevokeShareLink(sl.ID) || c.VerifyShareToken(sl.Token) {
		t.Fatalf("expected revoked share token to be rejected")
	}
}
