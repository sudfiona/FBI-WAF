package site

import (
	"fmt"
	"net/netip"
	"sort"
	"time"
)

// CCStats exposes limiter counters to the console.
func (r *Runtime) CCStats() (limited, banned, passed int64, tracked int) {
	return r.ccm.Stats()
}

// BanIP blocks an address for the given number of seconds. The ban is applied
// to the global limiter and to every site limiter, because a site with its own
// enabled CC manager never consults the global one.
func (r *Runtime) BanIP(ip string, seconds int) error {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return fmt.Errorf("invalid ip: %s", ip)
	}
	if seconds <= 0 {
		seconds = 600
	}
	d := time.Duration(seconds) * time.Second
	r.ccm.Ban(a, d)
	r.mu.RLock()
	sites := r.sites
	r.mu.RUnlock()
	for _, s := range sites {
		if s.ccm != nil {
			s.ccm.Ban(a, d)
		}
	}
	return nil
}

// BanRecord is one active ban with the scope it belongs to ("*" for the global
// limiter).
type BanRecord struct {
	IP    string    `json:"ip"`
	Until time.Time `json:"until"`
	Site  string    `json:"site"`
}

// Bans lists every active ban across the global and per-site limiters,
// de-duplicated on (ip, site) and sorted by expiry.
func (r *Runtime) Bans() []BanRecord {
	out := make([]BanRecord, 0, 16)
	for _, b := range r.ccm.ListBans() {
		out = append(out, BanRecord{IP: b.IP, Until: b.Until, Site: "*"})
	}
	r.mu.RLock()
	sites := r.sites
	r.mu.RUnlock()
	for _, s := range sites {
		if s.ccm == nil {
			continue
		}
		for _, b := range s.ccm.ListBans() {
			out = append(out, BanRecord{IP: b.IP, Until: b.Until, Site: s.Cfg.ID})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Until.Before(out[j].Until) })
	return out
}

// UnbanIP lifts a ban everywhere. It reports whether anything was removed.
func (r *Runtime) UnbanIP(ip string) (bool, error) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false, fmt.Errorf("invalid ip: %s", ip)
	}
	removed := r.ccm.Unban(a)
	r.mu.RLock()
	sites := r.sites
	r.mu.RUnlock()
	for _, s := range sites {
		if s.ccm != nil && s.ccm.Unban(a) {
			removed = true
		}
	}
	return removed, nil
}
