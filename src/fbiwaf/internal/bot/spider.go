package bot

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// SpiderResult represents the outcome of search-engine crawler verification.
type SpiderResult int

const (
	SpiderNotClaimed SpiderResult = iota
	SpiderVerified
	SpiderFake
	SpiderPending
)

func (r SpiderResult) String() string {
	switch r {
	case SpiderVerified:
		return "verified"
	case SpiderFake:
		return "fake"
	case SpiderPending:
		return "pending"
	default:
		return "none"
	}
}

// SpiderPolicy configures BT-WAF style fake-spider rDNS verification.
type SpiderPolicy struct {
	Enabled      bool   `json:"enabled"`
	Action       string `json:"action"` // observe | challenge | block
	CacheTTLSec  int    `json:"cache_ttl_sec"`
	LookupMS     int    `json:"lookup_timeout_ms"`
}

// SpiderStats exposes spider pool telemetry to the console.
type SpiderStats struct {
	Enabled       bool  `json:"enabled"`
	Action        string `json:"action"`
	CachedEntries int   `json:"cached_entries"`
	VerifiedTotal int64 `json:"verified_total"`
	FakeTotal     int64 `json:"fake_total"`
}

type spiderDef struct {
	name            string
	uaToken         string
	allowedSuffixes []string
}

var knownSpiders = []spiderDef{
	{name: "baidu", uaToken: "baiduspider", allowedSuffixes: []string{".baidu.com", ".baidu.jp"}},
	{name: "google", uaToken: "googlebot", allowedSuffixes: []string{".googlebot.com", ".google.com"}},
	{name: "bing", uaToken: "bingbot", allowedSuffixes: []string{".search.msn.com"}},
	{name: "sogou", uaToken: "sogou", allowedSuffixes: []string{".sogou.com"}},
	{name: "360", uaToken: "360spider", allowedSuffixes: []string{".so.com"}},
	{name: "bytedance", uaToken: "bytespider", allowedSuffixes: []string{".bytedance.com"}},
}

type cacheEntry struct {
	result  SpiderResult
	spider  string
	host    string
	expires time.Time
}

// Resolver abstracts reverse and forward DNS lookups for deterministic testing.
type Resolver interface {
	LookupAddr(ctx context.Context, addr string) ([]string, error)
	LookupHost(ctx context.Context, host string) ([]string, error)
}

// SpiderVerifier verifies search-engine crawlers via rDNS + forward DNS confirmation.
type SpiderVerifier struct {
	mu       sync.Mutex
	policy   SpiderPolicy
	resolver Resolver
	cache    map[string]cacheEntry
	maxCache int
	verified int64
	fake     int64
}

// NewSpiderVerifier constructs a bounded fake-spider verifier.
func NewSpiderVerifier(policy SpiderPolicy) *SpiderVerifier {
	if policy.CacheTTLSec <= 0 {
		policy.CacheTTLSec = 3600
	}
	if policy.LookupMS <= 0 {
		policy.LookupMS = 300
	}
	if policy.Action == "" {
		policy.Action = "observe"
	}
	return &SpiderVerifier{
		policy:   policy,
		resolver: net.DefaultResolver,
		cache:    make(map[string]cacheEntry),
		maxCache: 16384,
	}
}

// SetResolver overrides the DNS resolver (used in tests or custom DNS environments).
func (v *SpiderVerifier) SetResolver(r Resolver) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if r != nil {
		v.resolver = r
	}
}

// SetPolicy updates the active fake-spider policy.
func (v *SpiderVerifier) SetPolicy(p SpiderPolicy) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if p.CacheTTLSec <= 0 {
		p.CacheTTLSec = 3600
	}
	if p.LookupMS <= 0 {
		p.LookupMS = 300
	}
	if p.Action == "" {
		p.Action = "observe"
	}
	v.policy = p
}

// Policy returns a copy of the active spider policy.
func (v *SpiderVerifier) Policy() SpiderPolicy {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.policy
}

// Stats returns live verification metrics.
func (v *SpiderVerifier) Stats() SpiderStats {
	v.mu.Lock()
	defer v.mu.Unlock()
	return SpiderStats{
		Enabled:       v.policy.Enabled,
		Action:        v.policy.Action,
		CachedEntries: len(v.cache),
		VerifiedTotal: v.verified,
		FakeTotal:     v.fake,
	}
}

// Verify checks whether a request claiming a search-engine User-Agent comes from
// a genuine crawler IP via reverse-PTR + forward-A/AAAA confirmation.
func (v *SpiderVerifier) Verify(ctx context.Context, ip netip.Addr, ua string) (SpiderResult, string) {
	def, claimed := matchSpiderUA(ua)
	if !claimed {
		return SpiderNotClaimed, ""
	}
	v.mu.Lock()
	pol := v.policy
	res := v.resolver
	key := def.name + "|" + ip.Unmap().String()
	now := time.Now()
	if ent, ok := v.cache[key]; ok && now.Before(ent.expires) {
		v.mu.Unlock()
		return ent.result, def.name
	}
	v.mu.Unlock()

	if !pol.Enabled || !ip.IsValid() {
		return SpiderNotClaimed, def.name
	}

	lctx, cancel := context.WithTimeout(ctx, time.Duration(pol.LookupMS)*time.Millisecond)
	defer cancel()

	ipStr := ip.Unmap().String()
	names, err := res.LookupAddr(lctx, ipStr)
	outcome := SpiderFake
	matchedHost := ""
	if err == nil {
		for _, host := range names {
			h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
			if !hasAllowedSuffix(h, def.allowedSuffixes) {
				continue
			}
			addrs, err := res.LookupHost(lctx, h)
			if err != nil {
				continue
			}
			for _, a := range addrs {
				if parsed, err := netip.ParseAddr(a); err == nil && parsed.Unmap() == ip.Unmap() {
					outcome = SpiderVerified
					matchedHost = h
					break
				}
			}
			if outcome == SpiderVerified {
				break
			}
		}
	}

	v.mu.Lock()
	if len(v.cache) >= v.maxCache {
		// Evict expired entries first, then drop arbitrary oldest entry.
		for k, e := range v.cache {
			if now.After(e.expires) {
				delete(v.cache, k)
			}
		}
		if len(v.cache) >= v.maxCache {
			for k := range v.cache {
				delete(v.cache, k)
				break
			}
		}
	}
	v.cache[key] = cacheEntry{
		result:  outcome,
		spider:  def.name,
		host:    matchedHost,
		expires: now.Add(time.Duration(pol.CacheTTLSec) * time.Second),
	}
	if outcome == SpiderVerified {
		v.verified++
	} else {
		v.fake++
	}
	v.mu.Unlock()

	return outcome, def.name
}

func matchSpiderUA(ua string) (spiderDef, bool) {
	low := strings.ToLower(ua)
	for _, d := range knownSpiders {
		if strings.Contains(low, d.uaToken) {
			return d, true
		}
	}
	return spiderDef{}, false
}

func hasAllowedSuffix(host string, suffixes []string) bool {
	for _, suf := range suffixes {
		if strings.HasSuffix(host, suf) {
			return true
		}
	}
	return false
}
