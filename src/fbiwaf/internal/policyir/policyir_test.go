package policyir

import (
	"net/netip"
	"testing"

	"fbiwaf/internal/config"
)

func TestStoreCompileMatchLookupAndRollback(t *testing.T) {
	st := NewStore()
	cfg1 := &config.Config{
		Mode: config.ModeBlock,
		ACL: config.ACL{
			IPWhitelist: []string{"10.0.0.1", "192.168.10.0/24"},
			IPBlacklist: []string{"203.0.113.5", "198.51.100.0/24"},
		},
		Sites: []config.Site{
			{ID: "s1", Name: "Shop", Domains: []string{"shop.example.com", "*.api.example.com"}, Upstream: "http://127.0.0.1:8080", Mode: config.ModeBlock},
		},
	}

	snap1, err := st.CompileAndSwap(CompileInput{
		Config:          cfg1,
		ActiveRules:     94,
		GatedRules:      83,
		SemanticPacks:   2,
		EnabledCMSCount: 6,
		ThreatIntelIPs:  []string{"1.2.3.4"},
		ThreatIntelNets: []string{"45.33.32.0/24"},
		Reason:          "initial",
	})
	if err != nil {
		t.Fatalf("compile failed: %v", err)
	}
	if snap1.Meta.Revision != 1 || snap1.Meta.SiteCount != 1 {
		t.Fatalf("unexpected meta: %+v", snap1.Meta)
	}

	// Host matching: exact, with port, wildcard
	if s := snap1.MatchSite("SHOP.EXAMPLE.COM:443"); s == nil || s.ID != "s1" {
		t.Fatalf("exact host match failed: %+v", s)
	}
	if s := snap1.MatchSite("v1.api.example.com"); s == nil || s.ID != "s1" {
		t.Fatalf("wildcard host match failed: %+v", s)
	}
	if s := snap1.MatchSite("other.example.org"); s != nil {
		t.Fatalf("expected nil site for unknown host, got %+v", s)
	}

	// IP priority: whitelist > blacklist > threat_intel
	if d := snap1.LookupIP(netip.MustParseAddr("192.168.10.99")); d.Action != "whitelist" {
		t.Fatalf("expected whitelist, got %+v", d)
	}
	if d := snap1.LookupIP(netip.MustParseAddr("203.0.113.5")); d.Action != "blacklist" {
		t.Fatalf("expected blacklist, got %+v", d)
	}
	if d := snap1.LookupIP(netip.MustParseAddr("45.33.32.8")); d.Action != "threat_intel" {
		t.Fatalf("expected threat_intel, got %+v", d)
	}
	if d := snap1.LookupIP(netip.MustParseAddr("8.8.8.8")); d.Action != "" {
		t.Fatalf("expected empty decision, got %+v", d)
	}

	// Swap rev 2 and rollback to rev 1
	cfg2 := &config.Config{Mode: config.ModeMonitor}
	snap2, err := st.CompileAndSwap(CompileInput{Config: cfg2, Reason: "empty"})
	if err != nil || snap2.Meta.Revision != 2 || snap2.Meta.SiteCount != 0 {
		t.Fatalf("rev 2 failed: %v %+v", err, snap2)
	}
	snap3, err := st.Rollback(1)
	if err != nil {
		t.Fatalf("rollback failed: %v", err)
	}
	if snap3.Meta.Revision != 3 || snap3.Meta.SiteCount != 1 {
		t.Fatalf("expected restored site count under rev 3, got %+v", snap3.Meta)
	}
	if st.Load().MatchSite("shop.example.com") == nil {
		t.Fatal("active snapshot did not restore site after rollback")
	}
}
