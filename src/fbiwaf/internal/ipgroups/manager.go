package ipgroups

import (
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"fbiwaf/internal/config"
)

type ipRange struct {
	from netip.Addr
	to   netip.Addr
}

type compiledGroup struct {
	meta     config.IPGroup
	prefixes []netip.Prefix
	addrs    map[netip.Addr]bool
	ranges   []ipRange
}

// BuiltinGroups returns the read-only built-in IP groups shipped with FBI-WAF (17C.10.2 / 17B.8).
func BuiltinGroups() []config.IPGroup {
	return []config.IPGroup{
		{
			ID:          "builtin_loopback",
			Name:        "本地回环地址（内置）",
			Kind:        "builtin",
			Description: "IPv4/IPv6 本机回环段，用于本机嵌入部署与健康检查，不可删除",
			Entries:     []string{"127.0.0.0/8", "::1/128"},
			License:     "FBI-WAF Builtin",
			ReadOnly:    true,
		},
		{
			ID:          "builtin_ipv4_reserved",
			Name:        "IPv4 保留与私有地址（内置）",
			Kind:        "builtin",
			Description: "RFC1918 / RFC6598 / 链路本地 / 云元数据保留网段",
			Entries:     []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16"},
			License:     "RFC1918/RFC6598",
			ReadOnly:    true,
		},
		{
			ID:          "builtin_monitoring_local",
			Name:        "监控探针白名单（内置模板）",
			Kind:        "builtin",
			Description: "本地监控与拨测探针基础段，可在自定义组中扩展",
			Entries:     []string{"127.0.0.1/32", "::1/128"},
			License:     "FBI-WAF Builtin",
			ReadOnly:    true,
		},
	}
}

// DefaultMaliciousJA4 contains well-known community offensive scanner JA4 fingerprints (17C.10.3).
// Default mode is "observe" (never auto-block unless explicitly configured).
var DefaultMaliciousJA4 = map[string]string{
	"t13d1516h2_8daaf6152771_b0da82dd1658": "community:automated-scanner-profile-1",
	"t13d190900_9dc949149365_97f8aa674fd9": "community:headless-crawler-profile-1",
	"t12d190800_d83cc789557e_16bbda4055b2": "community:sqlmap-tls-profile",
	"t13d1715h2_5b57614c22b0_3d5424432f57": "community:nuclei-scanner-profile",
}

// Stats summarizes IP group and JA4 intel runtime counters.
type Stats struct {
	GroupCount       int    `json:"group_count"`
	Priority         string `json:"priority"`
	MaliciousJA4Mode string `json:"malicious_ja4_mode"`
	JA4HitsTotal     int64  `json:"ja4_hits_total"`
	JA4BlockedTotal  int64  `json:"ja4_blocked_total"`
	BlackGroupHits   int64  `json:"black_group_hits"`
	WhiteGroupHits   int64  `json:"white_group_hits"`
}

// Manager holds compiled IP groups, ACL priority policy, and malicious JA4 intel.
type Manager struct {
	mu              sync.RWMutex
	groups          map[string]*compiledGroup
	policy          config.ACLPolicy
	maliciousJA4    map[string]string
	ja4HitsTotal    atomic.Int64
	ja4BlockedTotal atomic.Int64
	blackGroupHits  atomic.Int64
	whiteGroupHits  atomic.Int64
}

// New builds a Manager from built-in + custom IP groups and ACLPolicy.
func New(custom []config.IPGroup, policy *config.ACLPolicy) *Manager {
	m := &Manager{}
	m.Reload(custom, policy)
	return m
}

// Reload atomically replaces compiled IP groups and ACL policy.
func (m *Manager) Reload(custom []config.IPGroup, policy *config.ACLPolicy) {
	eff := config.EffectiveACLPolicy(policy)
	gmap := make(map[string]*compiledGroup)
	for _, bg := range BuiltinGroups() {
		gmap[bg.ID] = compileGroup(bg)
	}
	for _, cg := range custom {
		if existing, ok := gmap[cg.ID]; ok && existing.meta.ReadOnly {
			continue // Never overwrite read-only built-in groups.
		}
		cp := cg
		if cp.Kind == "" {
			cp.Kind = "custom"
		}
		gmap[cp.ID] = compileGroup(cp)
	}
	ja4 := make(map[string]string, len(DefaultMaliciousJA4)+len(eff.CustomMaliciousJA4))
	for k, v := range DefaultMaliciousJA4 {
		ja4[strings.ToLower(k)] = v
	}
	for _, raw := range eff.CustomMaliciousJA4 {
		if s := strings.ToLower(strings.TrimSpace(raw)); s != "" {
			ja4[s] = "custom:malicious-ja4"
		}
	}

	m.mu.Lock()
	m.groups = gmap
	m.policy = eff
	m.maliciousJA4 = ja4
	m.mu.Unlock()
}

func compileGroup(g config.IPGroup) *compiledGroup {
	cg := &compiledGroup{
		meta:  g,
		addrs: make(map[netip.Addr]bool),
	}
	for _, raw := range g.Entries {
		s := strings.TrimSpace(raw)
		if p, err := netip.ParsePrefix(s); err == nil {
			cg.prefixes = append(cg.prefixes, p)
		} else if a, err := netip.ParseAddr(s); err == nil {
			cg.addrs[a.Unmap()] = true
		} else if parts := strings.Split(s, "-"); len(parts) == 2 {
			a, errA := netip.ParseAddr(strings.TrimSpace(parts[0]))
			b, errB := netip.ParseAddr(strings.TrimSpace(parts[1]))
			if errA == nil && errB == nil {
				cg.ranges = append(cg.ranges, ipRange{from: a.Unmap(), to: b.Unmap()})
			}
		}
	}
	return cg
}

// Contains reports whether ip belongs to the named IP group.
func (m *Manager) Contains(groupID string, ip netip.Addr) bool {
	if m == nil || !ip.IsValid() {
		return false
	}
	m.mu.RLock()
	cg := m.groups[groupID]
	m.mu.RUnlock()
	return matchGroup(cg, ip)
}

func matchGroup(cg *compiledGroup, ip netip.Addr) bool {
	if cg == nil || !ip.IsValid() {
		return false
	}
	u := ip.Unmap()
	if cg.addrs[u] {
		return true
	}
	for _, p := range cg.prefixes {
		if p.Contains(u) {
			return true
		}
	}
	for _, r := range cg.ranges {
		if u.Is4() == r.from.Is4() && u.Compare(r.from) >= 0 && u.Compare(r.to) <= 0 {
			return true
		}
	}
	return false
}

// EvaluateIPGroups checks if ip matches any configured whitelist or blacklist IP group,
// honoring ACLPolicy.Priority ("whitelist_first" or "blacklist_first").
// Returns ("whitelist", groupID), ("blacklist", groupID), or ("", "").
func (m *Manager) EvaluateIPGroups(ip netip.Addr) (string, string) {
	if m == nil || !ip.IsValid() {
		return "", ""
	}
	m.mu.RLock()
	prio := m.policy.Priority
	whiteIDs := m.policy.WhitelistGroupIDs
	blackIDs := m.policy.BlacklistGroupIDs
	groups := m.groups
	m.mu.RUnlock()

	checkWhite := func() string {
		for _, id := range whiteIDs {
			if matchGroup(groups[id], ip) {
				m.whiteGroupHits.Add(1)
				return id
			}
		}
		return ""
	}
	checkBlack := func() string {
		for _, id := range blackIDs {
			if matchGroup(groups[id], ip) {
				m.blackGroupHits.Add(1)
				return id
			}
		}
		return ""
	}

	if prio == "blacklist_first" {
		if id := checkBlack(); id != "" {
			return "blacklist", id
		}
		if id := checkWhite(); id != "" {
			return "whitelist", id
		}
		return "", ""
	}
	if id := checkWhite(); id != "" {
		return "whitelist", id
	}
	if id := checkBlack(); id != "" {
		return "blacklist", id
	}
	return "", ""
}

// Policy returns the current effective ACLPolicy.
func (m *Manager) Policy() config.ACLPolicy {
	if m == nil {
		return config.EffectiveACLPolicy(nil)
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.policy
}

// CheckMaliciousJA4 checks a JA4 fingerprint against the community + custom malicious set.
// Returns (matched, action "observe"|"block"|"", sourceLabel).
func (m *Manager) CheckMaliciousJA4(ja4 string) (bool, string, string) {
	if m == nil {
		return false, "", ""
	}
	fp := strings.ToLower(strings.TrimSpace(ja4))
	if fp == "" {
		return false, "", ""
	}
	m.mu.RLock()
	mode := m.policy.MaliciousJA4Mode
	src, ok := m.maliciousJA4[fp]
	m.mu.RUnlock()
	if !ok || mode == "off" {
		return false, "", ""
	}
	m.ja4HitsTotal.Add(1)
	if mode == "block" {
		m.ja4BlockedTotal.Add(1)
		return true, "block", src
	}
	return true, "observe", src
}

// ListGroups returns all built-in and custom IP groups sorted by kind then ID.
func (m *Manager) ListGroups() []config.IPGroup {
	if m == nil {
		return BuiltinGroups()
	}
	m.mu.RLock()
	out := make([]config.IPGroup, 0, len(m.groups))
	for _, cg := range m.groups {
		out = append(out, cg.meta)
	}
	m.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].ReadOnly != out[j].ReadOnly {
			return out[i].ReadOnly
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// ReferencedGroupIDs returns a map of groupID -> list of references (for safe delete protection, 17C.10.2).
func ReferencedGroupIDs(cfg *config.Config) map[string][]string {
	refs := make(map[string][]string)
	if cfg == nil || cfg.ACLPolicy == nil {
		return refs
	}
	for _, id := range cfg.ACLPolicy.BlacklistGroupIDs {
		refs[id] = append(refs[id], "acl_policy.blacklist_group_ids")
	}
	for _, id := range cfg.ACLPolicy.WhitelistGroupIDs {
		refs[id] = append(refs[id], "acl_policy.whitelist_group_ids")
	}
	return refs
}

// Stats returns live IP group & JA4 intel metrics.
func (m *Manager) Stats() Stats {
	if m == nil {
		return Stats{}
	}
	m.mu.RLock()
	st := Stats{
		GroupCount:       len(m.groups),
		Priority:         m.policy.Priority,
		MaliciousJA4Mode: m.policy.MaliciousJA4Mode,
	}
	m.mu.RUnlock()
	st.JA4HitsTotal = m.ja4HitsTotal.Load()
	st.JA4BlockedTotal = m.ja4BlockedTotal.Load()
	st.BlackGroupHits = m.blackGroupHits.Load()
	st.WhiteGroupHits = m.whiteGroupHits.Load()
	return st
}
