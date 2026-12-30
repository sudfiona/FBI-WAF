package cc

import (
	"net/netip"
	"testing"
	"time"
)

func TestObserveClientAggregatesIPv6WithoutInstallingBan(t *testing.T) {
	m := New(Config{RPS: 1, Burst: 1, AutoBan: time.Minute})
	a := netip.MustParseAddr("2001:db8:1:2::1")
	b := netip.MustParseAddr("2001:db8:1:2::2")
	c := netip.MustParseAddr("2001:db8:1:3::1")
	if got := m.ObserveClient(a, "ua", "scope", "", true); got != Allow {
		t.Fatal(got)
	}
	if got := m.ObserveClient(b, "ua", "scope", "", true); got != Limit {
		t.Fatalf("same /64 bypassed rate aggregation: %v", got)
	}
	if got := m.ObserveClient(a, "ua", "scope", "", true); got != Ban {
		t.Fatalf("burst signal missing: %v", got)
	}
	if len(m.ListBans()) != 0 {
		t.Fatal("observation installed ban")
	}
	if got := m.ObserveClient(c, "ua", "scope", "", true); got != Allow {
		t.Fatalf("different /64 shared rate: %v", got)
	}
	// Token validation remains original-address-bound, never prefix-bound.
	token := m.boundToken("pass", a, "ua", "scope", time.Now().Add(time.Minute))
	if got := m.ObserveClient(a, "ua", "scope", token, true); got != ChallengePass {
		t.Fatalf("valid clearance lost: %v", got)
	}
	if got := m.ObserveClient(b, "ua", "scope", token, true); got == ChallengePass {
		t.Fatal("clearance incorrectly bound to /64 instead of address")
	}
	if len(m.ListBans()) != 0 {
		t.Fatal("rejected prefix replay installed automatic ban")
	}
}
