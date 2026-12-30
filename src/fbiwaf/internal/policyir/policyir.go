package policyir

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"fbiwaf/internal/config"
)

// CompiledSite is an immutable hot-path representation of a protected application.
type CompiledSite struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Domains         []string `json:"domains"`
	Upstream        string   `json:"upstream"`
	Mode            string   `json:"mode"`
	RunMode         string   `json:"run_mode"`
	CMSProfiles     []string `json:"cms_profiles,omitempty"`
	ForceHTTPS      bool     `json:"force_https"`
	DynamicProtect  bool     `json:"dynamic_protect"`
	TamperEnabled   bool     `json:"tamper_enabled"`
	TamperAutoHeal  bool     `json:"tamper_auto_heal"`
	DLPEnabled      bool     `json:"dlp_enabled"`
	OriginCloaking  bool     `json:"origin_cloaking"`
	WhitelistedIPs  map[netip.Addr]struct{}
	WhitelistedNets []netip.Prefix
}

// IPDecision represents a fast-path IP verdict from the unified radix/prefix table.
type IPDecision struct {
	Action string // whitelist | blacklist | threat_intel | ""
	Source string
}

// CompileInput aggregates all five product policy domains into a single IR build.
type CompileInput struct {
	Config          *config.Config
	ActiveRules     int
	GatedRules      int
	SemanticPacks   int
	EnabledCMSCount int
	ThreatIntelIPs  []string
	ThreatIntelNets []string
	Reason          string
}

// RevisionMeta records lightweight metadata for revision history and rollback.
type RevisionMeta struct {
	Revision      uint64    `json:"revision"`
	Hash          string    `json:"hash"`
	CompiledAt    time.Time `json:"compiled_at"`
	Reason        string    `json:"reason,omitempty"`
	SiteCount     int       `json:"site_count"`
	ActiveRules   int       `json:"active_rules"`
	GatedRules    int       `json:"gated_rules"`
	SemanticPacks int       `json:"semantic_packs"`
	CMSProfiles   int       `json:"cms_profiles"`
	IntelEntries  int       `json:"intel_entries"`
}

// Snapshot is an immutable, lock-free compiled policy graph swapped atomically via RCU.
type Snapshot struct {
	Meta RevisionMeta

	sitesByID     map[string]*CompiledSite
	exactHosts    map[string]*CompiledSite
	wildcardHosts []wildcardEntry

	whitelistIPs  map[netip.Addr]string
	whitelistNets []labeledPrefix
	blacklistIPs  map[netip.Addr]string
	blacklistNets []labeledPrefix
	intelIPs      map[netip.Addr]string
	intelNets     []labeledPrefix
}

type wildcardEntry struct {
	suffix string // e.g. ".example.com"
	site   *CompiledSite
}

type labeledPrefix struct {
	prefix netip.Prefix
	source string
}

// MatchSite resolves a Host header to its compiled site with zero allocations.
func (s *Snapshot) MatchSite(host string) *CompiledSite {
	if s == nil {
		return nil
	}
	h := normalizeHost(host)
	if h == "" {
		return nil
	}
	if site, ok := s.exactHosts[h]; ok {
		return site
	}
	for _, wc := range s.wildcardHosts {
		if strings.HasSuffix(h, wc.suffix) && len(h) > len(wc.suffix) {
			return wc.site
		}
	}
	return nil
}

// SiteByID returns a compiled site by stable ID.
func (s *Snapshot) SiteByID(id string) *CompiledSite {
	if s == nil {
		return nil
	}
	return s.sitesByID[id]
}

// LookupIP evaluates unified IP priority:
// global whitelist > global blacklist > threat intelligence feed.
func (s *Snapshot) LookupIP(addr netip.Addr) IPDecision {
	if s == nil || !addr.IsValid() {
		return IPDecision{}
	}
	ip := addr.Unmap()
	if src, ok := s.whitelistIPs[ip]; ok {
		return IPDecision{Action: "whitelist", Source: src}
	}
	for _, lp := range s.whitelistNets {
		if lp.prefix.Contains(ip) {
			return IPDecision{Action: "whitelist", Source: lp.source}
		}
	}
	if src, ok := s.blacklistIPs[ip]; ok {
		return IPDecision{Action: "blacklist", Source: src}
	}
	for _, lp := range s.blacklistNets {
		if lp.prefix.Contains(ip) {
			return IPDecision{Action: "blacklist", Source: lp.source}
		}
	}
	if src, ok := s.intelIPs[ip]; ok {
		return IPDecision{Action: "threat_intel", Source: src}
	}
	for _, lp := range s.intelNets {
		if lp.prefix.Contains(ip) {
			return IPDecision{Action: "threat_intel", Source: lp.source}
		}
	}
	return IPDecision{}
}

// Summary returns a JSON-safe telemetry summary for the management console.
func (s *Snapshot) Summary() map[string]any {
	if s == nil {
		return map[string]any{"compiled": false}
	}
	sites := make([]map[string]any, 0, len(s.sitesByID))
	ids := make([]string, 0, len(s.sitesByID))
	for id := range s.sitesByID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		cs := s.sitesByID[id]
		sites = append(sites, map[string]any{
			"id":              cs.ID,
			"name":            cs.Name,
			"domains":         cs.Domains,
			"mode":            cs.Mode,
			"run_mode":        cs.RunMode,
			"force_https":     cs.ForceHTTPS,
			"dynamic_protect": cs.DynamicProtect,
			"tamper_enabled":  cs.TamperEnabled,
			"dlp_enabled":     cs.DLPEnabled,
		})
	}
	return map[string]any{
		"compiled":        true,
		"revision":        s.Meta.Revision,
		"hash":            s.Meta.Hash,
		"compiled_at":     s.Meta.CompiledAt,
		"reason":          s.Meta.Reason,
		"site_count":      s.Meta.SiteCount,
		"active_rules":    s.Meta.ActiveRules,
		"gated_rules":     s.Meta.GatedRules,
		"semantic_packs":  s.Meta.SemanticPacks,
		"cms_profiles":    s.Meta.CMSProfiles,
		"intel_entries":   s.Meta.IntelEntries,
		"whitelist_count": len(s.whitelistIPs) + len(s.whitelistNets),
		"blacklist_count": len(s.blacklistIPs) + len(s.blacklistNets),
		"sites":           sites,
	}
}

// Store holds the active RCU Snapshot and bounded revision history for instant rollback.
type Store struct {
	current atomic.Pointer[Snapshot]
	mu      sync.Mutex
	nextRev uint64
	history []*Snapshot
	maxHist int
}

// NewStore returns an initialized RCU PolicyIR store.
func NewStore() *Store {
	return &Store{maxHist: 32}
}

// Load returns the active compiled snapshot with zero lock contention.
func (st *Store) Load() *Snapshot {
	return st.current.Load()
}

// CompileAndSwap compiles all policy sources into an immutable Snapshot and atomically activates it.
func (st *Store) CompileAndSwap(in CompileInput) (*Snapshot, error) {
	if in.Config == nil {
		return nil, fmt.Errorf("policyir: nil config")
	}

	st.mu.Lock()
	defer st.mu.Unlock()

	rev := st.nextRev + 1
	snap := compile(in, rev)
	st.nextRev = rev
	st.current.Store(snap)
	st.history = append(st.history, snap)
	if len(st.history) > st.maxHist {
		st.history = st.history[len(st.history)-st.maxHist:]
	}
	return snap, nil
}

// History returns revision metadata ordered newest first.
func (st *Store) History() []RevisionMeta {
	st.mu.Lock()
	defer st.mu.Unlock()
	out := make([]RevisionMeta, 0, len(st.history))
	for i := len(st.history) - 1; i >= 0; i-- {
		out = append(out, st.history[i].Meta)
	}
	return out
}

// Rollback activates a previous compiled snapshot under a new monotonic revision.
func (st *Store) Rollback(targetRev uint64) (*Snapshot, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	var found *Snapshot
	for _, s := range st.history {
		if s.Meta.Revision == targetRev {
			found = s
			break
		}
	}
	if found == nil {
		return nil, fmt.Errorf("policyir: revision %d not found in history", targetRev)
	}
	cp := *found
	st.nextRev++
	cp.Meta.Revision = st.nextRev
	cp.Meta.CompiledAt = time.Now().UTC()
	cp.Meta.Reason = fmt.Sprintf("rollback to rev %d", targetRev)
	next := &cp
	st.current.Store(next)
	st.history = append(st.history, next)
	if len(st.history) > st.maxHist {
		st.history = st.history[len(st.history)-st.maxHist:]
	}
	return next, nil
}

func compile(in CompileInput, rev uint64) *Snapshot {
	cfg := in.Config
	snap := &Snapshot{
		sitesByID:    make(map[string]*CompiledSite, len(cfg.Sites)),
		exactHosts:   make(map[string]*CompiledSite, len(cfg.Sites)*2),
		whitelistIPs: make(map[netip.Addr]string),
		blacklistIPs: make(map[netip.Addr]string),
		intelIPs:     make(map[netip.Addr]string),
	}

	for _, sc := range cfg.Sites {
		cs := &CompiledSite{
			ID:             sc.ID,
			Name:           sc.Name,
			Domains:        append([]string(nil), sc.Domains...),
			Upstream:       sc.Upstream,
			Mode:           string(sc.Mode),
			RunMode:        sc.RunMode,
			ForceHTTPS:     sc.ForceHTTPS || sc.SSL.CertFile != "",
			DynamicProtect: sc.Dynamic,
			TamperEnabled:  sc.Tamper,
			DLPEnabled:     sc.Fusion != nil && sc.Fusion.EnableResponseDetect,
			OriginCloaking: sc.RunMode == "cloud_gateway",
			WhitelistedIPs: make(map[netip.Addr]struct{}),
		}
		if cs.Mode == "" {
			cs.Mode = string(cfg.Mode)
		}
		if cs.RunMode == "" {
			cs.RunMode = "reverse_proxy"
		}
		for _, raw := range sc.Whitelist {
			if a, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil {
				cs.WhitelistedIPs[a.Unmap()] = struct{}{}
			} else if p, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil {
				cs.WhitelistedNets = append(cs.WhitelistedNets, p)
			}
		}
		snap.sitesByID[cs.ID] = cs
		for _, dom := range sc.Domains {
			d := strings.ToLower(strings.TrimSpace(dom))
			if d == "" {
				continue
			}
			if strings.HasPrefix(d, "*.") {
				snap.wildcardHosts = append(snap.wildcardHosts, wildcardEntry{
					suffix: d[1:], // keep leading dot
					site:   cs,
				})
			} else {
				snap.exactHosts[d] = cs
			}
		}
	}
	// Longer wildcard suffix wins (more specific domain match first).
	sort.SliceStable(snap.wildcardHosts, func(i, j int) bool {
		return len(snap.wildcardHosts[i].suffix) > len(snap.wildcardHosts[j].suffix)
	})

	addIPList(cfg.ACL.IPWhitelist, "acl:whitelist", snap.whitelistIPs, &snap.whitelistNets)
	addIPList(cfg.ACL.IPBlacklist, "acl:blacklist", snap.blacklistIPs, &snap.blacklistNets)
	addIPList(in.ThreatIntelIPs, "feedhub:intel", snap.intelIPs, &snap.intelNets)
	addIPList(in.ThreatIntelNets, "feedhub:intel", snap.intelIPs, &snap.intelNets)

	rawHashPayload, _ := json.Marshal(struct {
		Sites   int
		Rules   int
		Gated   int
		Packs   int
		CMS     int
		WL      int
		BL      int
		Intel   int
		Mode    config.Mode
		Domains []string
	}{
		Sites: len(snap.sitesByID), Rules: in.ActiveRules, Gated: in.GatedRules,
		Packs: in.SemanticPacks, CMS: in.EnabledCMSCount,
		WL: len(snap.whitelistIPs) + len(snap.whitelistNets),
		BL: len(snap.blacklistIPs) + len(snap.blacklistNets),
		Intel: len(snap.intelIPs) + len(snap.intelNets),
		Mode: cfg.Mode, Domains: sortedKeys(snap.exactHosts),
	})
	sum := sha256.Sum256(rawHashPayload)
	snap.Meta = RevisionMeta{
		Revision:      rev,
		Hash:          hex.EncodeToString(sum[:8]),
		CompiledAt:    time.Now().UTC(),
		Reason:        in.Reason,
		SiteCount:     len(snap.sitesByID),
		ActiveRules:   in.ActiveRules,
		GatedRules:    in.GatedRules,
		SemanticPacks: in.SemanticPacks,
		CMSProfiles:   in.EnabledCMSCount,
		IntelEntries:  len(snap.intelIPs) + len(snap.intelNets),
	}
	return snap
}

func addIPList(entries []string, source string, ips map[netip.Addr]string, nets *[]labeledPrefix) {
	for _, raw := range entries {
		v := strings.TrimSpace(raw)
		if v == "" {
			continue
		}
		if a, err := netip.ParseAddr(v); err == nil {
			ips[a.Unmap()] = source
			continue
		}
		if p, err := netip.ParsePrefix(v); err == nil {
			*nets = append(*nets, labeledPrefix{prefix: p, source: source})
		}
	}
}

func normalizeHost(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	if idx := strings.LastIndex(h, ":"); idx > 0 && !strings.Contains(h[idx:], "]") {
		h = h[:idx]
	}
	return strings.TrimSuffix(h, ".")
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
