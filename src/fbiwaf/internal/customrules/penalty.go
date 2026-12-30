package customrules

import (
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// DefaultPenaltyCap is the hard cap on active penalty entries (4.2 hard boundary: full -> alarm, no silent eviction).
const DefaultPenaltyCap = 65536

// PenaltyEntry represents one active temporary penalty issued by a 17C.8 penalty rule (C03).
type PenaltyEntry struct {
	Key       string    `json:"key"`
	IP        string    `json:"ip"`
	SiteID    string    `json:"site_id"`
	RuleID    string    `json:"rule_id"`
	RuleName  string    `json:"rule_name"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	HitCount  int64     `json:"hit_count"`
}

// PenaltyStats summarizes bounded penalty table health.
type PenaltyStats struct {
	ActivePenalties int   `json:"active_penalties"`
	Cap             int   `json:"cap"`
	CapReachedTotal int64 `json:"cap_reached_total"`
	AddedTotal      int64 `json:"added_total"`
	UnbannedTotal   int64 `json:"unbanned_total"`
}

// PenaltyTable tracks bounded temporary penalties with TTL expiry and IPv6 /64 aggregation.
type PenaltyTable struct {
	mu              sync.RWMutex
	cap             int
	entries         map[string]*PenaltyEntry
	capReachedTotal atomic.Int64
	addedTotal      atomic.Int64
	unbannedTotal   atomic.Int64
}

// NewPenaltyTable creates a bounded penalty table.
func NewPenaltyTable(cap int) *PenaltyTable {
	if cap <= 0 {
		cap = DefaultPenaltyCap
	}
	return &PenaltyTable{
		cap:     cap,
		entries: make(map[string]*PenaltyEntry),
	}
}

// NormalizePenaltyIP aggregates IPv6 to /64 per 17.4 so attackers cannot rotate addresses within a /64.
func NormalizePenaltyIP(ip netip.Addr) string {
	if !ip.IsValid() {
		return ""
	}
	u := ip.Unmap()
	if u.Is6() {
		return netip.PrefixFrom(u, 64).Masked().String()
	}
	return u.String()
}

func penaltyKey(siteID, normIP string) string {
	return siteID + "|" + normIP
}

// Add inserts or extends a penalty entry. Returns false if the table is at hard cap (4.2).
func (pt *PenaltyTable) Add(ip netip.Addr, siteID, ruleID, ruleName string, ttl time.Duration, now time.Time) bool {
	if pt == nil || !ip.IsValid() || ttl <= 0 {
		return false
	}
	if now.IsZero() {
		now = time.Now()
	}
	normIP := NormalizePenaltyIP(ip)
	key := penaltyKey(siteID, normIP)

	pt.mu.Lock()
	defer pt.mu.Unlock()

	if existing, ok := pt.entries[key]; ok {
		exp := now.Add(ttl)
		if exp.After(existing.ExpiresAt) {
			existing.ExpiresAt = exp
		}
		existing.RuleID = ruleID
		existing.RuleName = ruleName
		existing.HitCount++
		return true
	}

	// Purge expired entries before checking hard cap.
	if len(pt.entries) >= pt.cap {
		for k, e := range pt.entries {
			if !now.Before(e.ExpiresAt) {
				delete(pt.entries, k)
			}
		}
	}
	if len(pt.entries) >= pt.cap {
		pt.capReachedTotal.Add(1)
		return false
	}
	pt.entries[key] = &PenaltyEntry{
		Key:       key,
		IP:        normIP,
		SiteID:    siteID,
		RuleID:    ruleID,
		RuleName:  ruleName,
		CreatedAt: now,
		ExpiresAt: now.Add(ttl),
		HitCount:  1,
	}
	pt.addedTotal.Add(1)
	return true
}

// Check returns the active penalty entry for (siteID, ip) or global ("", ip) if present and unexpired.
func (pt *PenaltyTable) Check(ip netip.Addr, siteID string, now time.Time) (PenaltyEntry, bool) {
	if pt == nil || !ip.IsValid() {
		return PenaltyEntry{}, false
	}
	if now.IsZero() {
		now = time.Now()
	}
	normIP := NormalizePenaltyIP(ip)
	keys := []string{penaltyKey(siteID, normIP)}
	if siteID != "" {
		keys = append(keys, penaltyKey("", normIP))
	}

	pt.mu.RLock()
	var found *PenaltyEntry
	var expiredKey string
	for _, k := range keys {
		if e, ok := pt.entries[k]; ok {
			if now.Before(e.ExpiresAt) {
				cp := *e
				pt.mu.RUnlock()
				return cp, true
			}
			expiredKey = k
			found = e
		}
	}
	pt.mu.RUnlock()

	if found != nil && expiredKey != "" {
		pt.mu.Lock()
		if e, ok := pt.entries[expiredKey]; ok && !now.Before(e.ExpiresAt) {
			delete(pt.entries, expiredKey)
		}
		pt.mu.Unlock()
	}
	return PenaltyEntry{}, false
}

// Unban removes matching penalty entries by IP (or full key) and optional siteID.
func (pt *PenaltyTable) Unban(siteID, ipOrKey string) int {
	if pt == nil {
		return 0
	}
	target := strings.TrimSpace(ipOrKey)
	if target == "" {
		return 0
	}
	// Also normalize if it parses as an IP.
	normTarget := target
	if a, err := netip.ParseAddr(target); err == nil {
		normTarget = NormalizePenaltyIP(a)
	}
	pt.mu.Lock()
	defer pt.mu.Unlock()
	removed := 0
	for k, e := range pt.entries {
		if siteID != "" && e.SiteID != siteID {
			continue
		}
		if k == target || e.IP == target || e.IP == normTarget {
			delete(pt.entries, k)
			removed++
		}
	}
	if removed > 0 {
		pt.unbannedTotal.Add(int64(removed))
	}
	return removed
}

// UnbanAll removes all penalties (optionally filtered by siteID).
func (pt *PenaltyTable) UnbanAll(siteID string) int {
	if pt == nil {
		return 0
	}
	pt.mu.Lock()
	defer pt.mu.Unlock()
	removed := 0
	for k, e := range pt.entries {
		if siteID != "" && e.SiteID != siteID {
			continue
		}
		delete(pt.entries, k)
		removed++
	}
	if removed > 0 {
		pt.unbannedTotal.Add(int64(removed))
	}
	return removed
}

// List returns active (unexpired) penalty entries sorted by CreatedAt descending.
func (pt *PenaltyTable) List(siteID string, now time.Time) []PenaltyEntry {
	if pt == nil {
		return nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	pt.mu.RLock()
	out := make([]PenaltyEntry, 0, len(pt.entries))
	for _, e := range pt.entries {
		if !now.Before(e.ExpiresAt) {
			continue
		}
		if siteID != "" && e.SiteID != siteID {
			continue
		}
		out = append(out, *e)
	}
	pt.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out
}

// Stats returns live penalty table counters.
func (pt *PenaltyTable) Stats(now time.Time) PenaltyStats {
	if pt == nil {
		return PenaltyStats{}
	}
	if now.IsZero() {
		now = time.Now()
	}
	pt.mu.RLock()
	active := 0
	for _, e := range pt.entries {
		if now.Before(e.ExpiresAt) {
			active++
		}
	}
	pt.mu.RUnlock()
	return PenaltyStats{
		ActivePenalties: active,
		Cap:             pt.cap,
		CapReachedTotal: pt.capReachedTotal.Load(),
		AddedTotal:      pt.addedTotal.Load(),
		UnbannedTotal:   pt.unbannedTotal.Load(),
	}
}
