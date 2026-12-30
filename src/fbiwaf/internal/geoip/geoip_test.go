package geoip

import (
	"net/netip"
	"testing"
)

func TestGeoIPAndIDCEnforcement(t *testing.T) {
	eng := NewEngine(Policy{
		Enabled:      true,
		Action:       "block",
		CountryBlock: []string{"US"},
		BlockIDC:     true,
	})

	// Localhost is never blocked
	if d := eng.Evaluate(netip.MustParseAddr("127.0.0.1")); d.Blocked {
		t.Fatalf("expected localhost pass, got %+v", d)
	}
	// Alibaba Cloud IDC IP blocked by BlockIDC
	if d := eng.Evaluate(netip.MustParseAddr("47.74.10.2")); !d.Blocked || !d.Info.IsIDC {
		t.Fatalf("expected IDC block, got %+v", d)
	}
	// Ordinary CN residential/DNS IP passes
	if d := eng.Evaluate(netip.MustParseAddr("114.114.114.114")); d.Blocked || d.Info.Country != "CN" {
		t.Fatalf("expected CN pass, got %+v", d)
	}
	// Custom CIDR addition works and obeys CountryAllow
	if err := eng.AddCIDR("198.51.100.0/24", Info{Country: "JP", Org: "Test JP"}); err != nil {
		t.Fatal(err)
	}
	eng.SetPolicy(Policy{Enabled: true, Action: "challenge", CountryAllow: []string{"CN"}})
	if d := eng.Evaluate(netip.MustParseAddr("198.51.100.5")); !d.Blocked || d.Action != "challenge" {
		t.Fatalf("expected JP challenge under CN-only allowlist, got %+v", d)
	}
}
