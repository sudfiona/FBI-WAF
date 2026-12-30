package ipgroups

import (
	"net/netip"
	"testing"

	"fbiwaf/internal/config"
)

func TestIPGroupsPriorityAndMaliciousJA4(t *testing.T) {
	custom := []config.IPGroup{
		{ID: "corp", Name: "Corp", Kind: "custom", Entries: []string{"198.51.100.0/24", "203.0.113.10-203.0.113.20"}},
		{ID: "bad", Name: "Bad", Kind: "custom", Entries: []string{"198.51.100.50"}},
	}
	pol := &config.ACLPolicy{
		Priority:          "whitelist_first",
		WhitelistGroupIDs: []string{"corp"},
		BlacklistGroupIDs: []string{"bad"},
		MaliciousJA4Mode:  "observe",
	}
	m := New(custom, pol)

	ipOverlap := netip.MustParseAddr("198.51.100.50")
	if act, gid := m.EvaluateIPGroups(ipOverlap); act != "whitelist" || gid != "corp" {
		t.Fatalf("expected whitelist_first to return whitelist/corp, got %s/%s", act, gid)
	}
	if !m.Contains("corp", netip.MustParseAddr("203.0.113.15")) {
		t.Fatalf("expected IP range match in corp group")
	}
	if !m.Contains("builtin_loopback", netip.MustParseAddr("127.0.0.1")) {
		t.Fatalf("expected builtin_loopback to match 127.0.0.1")
	}

	// Switch to blacklist_first (17C.10.1)
	pol.Priority = "blacklist_first"
	pol.MaliciousJA4Mode = "block"
	m.Reload(custom, pol)
	if act, gid := m.EvaluateIPGroups(ipOverlap); act != "blacklist" || gid != "bad" {
		t.Fatalf("expected blacklist_first to return blacklist/bad, got %s/%s", act, gid)
	}

	// Malicious JA4 check
	matched, act, src := m.CheckMaliciousJA4("t13d1516h2_8daaf6152771_b0da82dd1658")
	if !matched || act != "block" || src == "" {
		t.Fatalf("expected JA4 block match, got matched=%v act=%q src=%q", matched, act, src)
	}
}
