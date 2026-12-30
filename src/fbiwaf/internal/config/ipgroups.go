package config

import (
	"fmt"
	"regexp"
	"strings"
)

// 17C.10 IP Groups & ACL Priority / Malicious JA4 Intel configuration.
const (
	MaxIPGroups        = 200
	MaxEntriesPerGroup = 100000
)

var validIPGroupIDRe = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

// IPGroup defines a reusable set of IPs, CIDRs, or IP ranges (17C.10.2).
type IPGroup struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Kind        string   `json:"kind"` // builtin|custom|subscription
	Description string   `json:"description,omitempty"`
	Entries     []string `json:"entries"`
	SourceURL   string   `json:"source_url,omitempty"`
	License     string   `json:"license,omitempty"`
	UpdatedAt   string   `json:"updated_at,omitempty"`
	ReadOnly    bool     `json:"read_only,omitempty"`
}

// ACLPolicy controls 17C.10 blacklist/whitelist priority and JA4 malicious fingerprint intelligence.
type ACLPolicy struct {
	// Priority: "whitelist_first" (default, 17B.8/20.4) or "blacklist_first" (17C.10.1).
	Priority string `json:"priority,omitempty"`
	// BlacklistGroupIDs / WhitelistGroupIDs bind IPGroup IDs directly to global black/white lists.
	BlacklistGroupIDs []string `json:"blacklist_group_ids,omitempty"`
	WhitelistGroupIDs []string `json:"whitelist_group_ids,omitempty"`
	// MaliciousJA4Mode: "off" | "observe" (default, 17C.10.3) | "block".
	MaliciousJA4Mode string `json:"malicious_ja4_mode,omitempty"`
	// CustomMaliciousJA4 adds operator-defined JA4 fingerprints to the malicious set.
	CustomMaliciousJA4 []string `json:"custom_malicious_ja4,omitempty"`
}

// EffectiveACLPolicy fills safe defaults.
func EffectiveACLPolicy(in *ACLPolicy) ACLPolicy {
	out := ACLPolicy{
		Priority:         "whitelist_first",
		MaliciousJA4Mode: "observe",
	}
	if in == nil {
		return out
	}
	if p := strings.ToLower(strings.TrimSpace(in.Priority)); p != "" {
		out.Priority = p
	}
	if m := strings.ToLower(strings.TrimSpace(in.MaliciousJA4Mode)); m != "" {
		out.MaliciousJA4Mode = m
	}
	out.BlacklistGroupIDs = append([]string(nil), in.BlacklistGroupIDs...)
	out.WhitelistGroupIDs = append([]string(nil), in.WhitelistGroupIDs...)
	out.CustomMaliciousJA4 = append([]string(nil), in.CustomMaliciousJA4...)
	return out
}

// ValidateIPGroups validates operator-configured IP groups.
func ValidateIPGroups(groups []IPGroup) error {
	if len(groups) > MaxIPGroups {
		return fmt.Errorf("ip_groups count %d exceeds max %d", len(groups), MaxIPGroups)
	}
	seen := make(map[string]bool, len(groups))
	for i, g := range groups {
		at := fmt.Sprintf("ip_groups[%d]", i)
		id := strings.TrimSpace(g.ID)
		if !validIPGroupIDRe.MatchString(id) {
			return fmt.Errorf("%s.id %q must match [a-zA-Z0-9_-]{1,64}", at, id)
		}
		if seen[id] {
			return fmt.Errorf("%s.id %q is duplicated", at, id)
		}
		seen[id] = true
		if strings.TrimSpace(g.Name) == "" {
			return fmt.Errorf("%s.name is required", at)
		}
		kind := strings.ToLower(strings.TrimSpace(g.Kind))
		if kind == "" {
			kind = "custom"
		}
		switch kind {
		case "builtin", "custom", "subscription":
		default:
			return fmt.Errorf("%s.kind %q is invalid", at, g.Kind)
		}
		if len(g.Entries) > MaxEntriesPerGroup {
			return fmt.Errorf("%s.entries exceeds max %d", at, MaxEntriesPerGroup)
		}
		for ei, entry := range g.Entries {
			if err := validateCustomIPOrCIDR(entry); err != nil {
				return fmt.Errorf("%s.entries[%d]: %w", at, ei, err)
			}
		}
	}
	return nil
}

// ValidateACLPolicy validates ACL priority and JA4 intel mode.
func ValidateACLPolicy(p *ACLPolicy) error {
	if p == nil {
		return nil
	}
	if prio := strings.ToLower(strings.TrimSpace(p.Priority)); prio != "" && prio != "whitelist_first" && prio != "blacklist_first" {
		return fmt.Errorf("acl_policy.priority %q must be whitelist_first or blacklist_first", p.Priority)
	}
	if mode := strings.ToLower(strings.TrimSpace(p.MaliciousJA4Mode)); mode != "" && mode != "off" && mode != "observe" && mode != "block" {
		return fmt.Errorf("acl_policy.malicious_ja4_mode %q must be off, observe, or block", p.MaliciousJA4Mode)
	}
	return nil
}
