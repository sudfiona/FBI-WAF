package cc

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"fbiwaf/internal/config"
)

// RateAction is the action selected by the 17C.3 rate limiter.
type RateAction string

const (
	RateActionAllow     RateAction = "allow"
	RateActionObserve   RateAction = "observe"
	RateActionChallenge RateAction = "challenge"
	RateActionBlock     RateAction = "block"
	RateActionBan       RateAction = "ban"
	RateActionThrottle  RateAction = "throttle"
)

// actionSeverity ranks actions per 17C.3.3:
// throttle > ban > block > challenge > observe > allow
func actionSeverity(a RateAction) int {
	switch a {
	case RateActionThrottle:
		return 5
	case RateActionBan:
		return 4
	case RateActionBlock:
		return 3
	case RateActionChallenge:
		return 2
	case RateActionObserve:
		return 1
	default:
		return 0
	}
}

// RateRequest carries request attributes for 17C.3 multi-dimensional rate limiting.
type RateRequest struct {
	SiteID          string
	IP              netip.Addr
	Path            string
	SessionID       string
	HumanTokenValid bool
	Whitelisted     bool
	VerifiedGoodBot bool
}

// RateDecision is the unified output of RateLimiter.Evaluate.
type RateDecision struct {
	Action        RateAction `json:"action"`
	RuleName      string     `json:"rule_name,omitempty"`
	Dimension     string     `json:"dimension,omitempty"`
	KeyHash       string     `json:"key_hash,omitempty"`
	Count         int        `json:"count,omitempty"`
	Threshold     int        `json:"threshold,omitempty"`
	WindowSec     int        `json:"window_sec,omitempty"`
	ActionTTLSec  int        `json:"action_ttl_sec,omitempty"`
	Detail        string     `json:"detail,omitempty"`
	ObserveOnly   bool       `json:"observe_only,omitempty"`
	BanCapReached bool       `json:"ban_cap_reached,omitempty"`
}

// RateLogEntry records one triggered rate-limit event (17C.3.6).
type RateLogEntry struct {
	ID          string     `json:"id"`
	SiteID      string     `json:"site_id"`
	RuleName    string     `json:"rule_name"`
	IP          string     `json:"ip"`
	Path        string     `json:"path,omitempty"`
	Key         string     `json:"key"`
	Action      RateAction `json:"action"`
	Detail      string     `json:"detail"`
	Hits        int64      `json:"hits"`
	StartedAt   time.Time  `json:"started_at"`
	ExpiresAt   time.Time  `json:"expires_at"`
	TriggeredAt time.Time  `json:"triggered_at"`
	Status      string     `json:"status"` // active | unbanned | expired
}

type compiledRule struct {
	cfg        config.RateLimitRule
	pathRe     *regexp.Regexp
	exemptNets []netip.Prefix
	steps      []config.RateLimitStep
	maxWinSec  int
	bucketSec  int64 // fixed ring bucket span in seconds (>= 1)
}

type activePenalty struct {
	key       string
	siteID    string
	ip        string
	path      string
	ruleName  string
	action    RateAction
	detail    string
	startedAt time.Time
	expiresAt time.Time
	hits      int64
	logIndex  int
}

// ringSlots bounds per-key memory to ~1 KiB regardless of attack RPS (eliminates
// unbounded []time.Time OOM under high-RPS CC floods).
const ringSlots = 64

type ringCounter struct {
	bucketSec int64
	epochs    [ringSlots]int64
	counts    [ringSlots]uint32
	lastSeen  time.Time
}

func (c *ringCounter) record(now time.Time, bucketSec int64) {
	if bucketSec <= 0 {
		bucketSec = 1
	}
	if c.bucketSec != bucketSec {
		*c = ringCounter{bucketSec: bucketSec}
	}
	epoch := now.Unix() / bucketSec
	slot := int(epoch % ringSlots)
	if slot < 0 {
		slot += ringSlots
	}
	if c.epochs[slot] != epoch {
		c.epochs[slot] = epoch
		c.counts[slot] = 1
	} else {
		c.counts[slot]++
	}
	c.lastSeen = now
}

func (c *ringCounter) countWithin(now time.Time, windowSec int) int {
	if windowSec <= 0 || c.bucketSec <= 0 {
		return 0
	}
	nowEpoch := now.Unix() / c.bucketSec
	span := int64(windowSec) / c.bucketSec
	if int64(windowSec)%c.bucketSec != 0 {
		span++
	}
	if span < 1 {
		span = 1
	}
	minEpoch := nowEpoch - span + 1
	var total uint64
	for i := 0; i < ringSlots; i++ {
		ep := c.epochs[i]
		if ep >= minEpoch && ep <= nowEpoch {
			total += uint64(c.counts[i])
		}
	}
	if total > 1<<30 {
		return 1 << 30
	}
	return int(total)
}

type tokenBucket struct {
	tokens   float64
	lastFill time.Time
}

// RateLimiterStats is a point-in-time snapshot of 17C.3 rate limiter runtime metrics.
type RateLimiterStats struct {
	Enabled            bool                 `json:"enabled"`
	RulesCount         int                  `json:"rules_count"`
	TrackedKeys        int                  `json:"tracked_keys"`
	ActivePenalties    int                  `json:"active_penalties"`
	BanCap             int                  `json:"ban_cap"`
	EvaluatedTotal     int64                `json:"evaluated_total"`
	TriggeredTotal     map[RateAction]int64 `json:"triggered_total"`
	BanCapReachedTotal int64                `json:"ban_cap_reached_total"`
	UnbannedTotal      int64                `json:"unbanned_total"`
}

// RateLimiter implements 17C.3 multi-dimensional O(1)-memory sliding-window +
// token-bucket frequency limiting, 17B.14 per-URL CC, staircase escalation,
// IPv6 /64 aggregation, bounded ban table, hit logs, and one-click unban.
type RateLimiter struct {
	mu            sync.Mutex
	nowFn         func() time.Time
	enabled       bool
	observeOnly   bool
	ipv6PrefixLen int
	maxBanEntries int
	maxBanTTLSec  int
	rules         []compiledRule

	// Counters keyed by ruleName + "|" + dimensionKey
	counters map[string]*ringCounter
	buckets  map[string]*tokenBucket
	// Active penalties keyed by ruleName + "|" + dimensionKey
	penalties map[string]*activePenalty
	logs      []RateLogEntry
	nextLogID int64
	lastGC    time.Time

	// Prometheus / observability runtime counters
	evaluatedTotal     int64
	triggeredTotal     map[RateAction]int64
	banCapReachedTotal int64
	unbannedTotal      int64
}

const (
	maxRateTrackedKeys = 65536
	maxRateLogEntries  = 4096
)

// NewRateLimiter builds a 17C.3 rate limiter from configuration.
func NewRateLimiter(cfg config.RateLimitConfig) *RateLimiter {
	rl := &RateLimiter{
		nowFn:          time.Now,
		counters:       map[string]*ringCounter{},
		buckets:        map[string]*tokenBucket{},
		penalties:      map[string]*activePenalty{},
		triggeredTotal: map[RateAction]int64{},
		lastGC:         time.Now(),
	}
	rl.SetConfig(cfg)
	return rl
}

// SetClock overrides time source for deterministic testing.
func (rl *RateLimiter) SetClock(fn func() time.Time) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if fn != nil {
		rl.nowFn = fn
	} else {
		rl.nowFn = time.Now
	}
}

// SetConfig updates rules while preserving active penalties and logs.
func (rl *RateLimiter) SetConfig(cfg config.RateLimitConfig) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.enabled = cfg.Enabled
	rl.observeOnly = cfg.ObserveOnly
	rl.ipv6PrefixLen = cfg.IPv6PrefixLen
	if rl.ipv6PrefixLen <= 0 {
		rl.ipv6PrefixLen = 64
	}
	rl.maxBanEntries = cfg.MaxBanEntries
	if rl.maxBanEntries <= 0 {
		rl.maxBanEntries = maxRateTrackedKeys
	}
	rl.maxBanTTLSec = cfg.MaxBanTTLSec
	if rl.maxBanTTLSec <= 0 {
		rl.maxBanTTLSec = 86400
	}

	compiled := make([]compiledRule, 0, len(cfg.Rules))
	for _, r := range cfg.Rules {
		if !r.Enabled {
			continue
		}
		cr := compiledRule{cfg: r}
		if r.PathMatch == "regex" && r.PathPattern != "" {
			if re, err := regexp.Compile(r.PathPattern); err == nil {
				cr.pathRe = re
			} else {
				continue
			}
		}
		for _, raw := range r.ExemptIPs {
			s := strings.TrimSpace(raw)
			if strings.Contains(s, "/") {
				if p, err := netip.ParsePrefix(s); err == nil {
					cr.exemptNets = append(cr.exemptNets, p.Masked())
				}
			} else if a, err := netip.ParseAddr(s); err == nil {
				a = a.Unmap()
				cr.exemptNets = append(cr.exemptNets, netip.PrefixFrom(a, a.BitLen()))
			}
		}
		if len(r.Staircase) > 0 {
			cr.steps = append([]config.RateLimitStep(nil), r.Staircase...)
		} else {
			ttl := r.ActionTTLSec
			if ttl <= 0 {
				ttl = 600
			}
			cr.steps = []config.RateLimitStep{{
				WindowSec:    r.WindowSec,
				Threshold:    r.Threshold,
				Action:       r.Action,
				ActionTTLSec: ttl,
			}}
		}
		cr.maxWinSec = maxWindowSec(cr.steps)
		cr.bucketSec = int64((cr.maxWinSec + ringSlots - 1) / ringSlots)
		if cr.bucketSec < 1 {
			cr.bucketSec = 1
		}
		compiled = append(compiled, cr)
	}
	// Higher priority first; path-scoped rules take precedence over site/global.
	sort.SliceStable(compiled, func(i, j int) bool {
		if compiled[i].cfg.Priority != compiled[j].cfg.Priority {
			return compiled[i].cfg.Priority > compiled[j].cfg.Priority
		}
		return scopeRank(compiled[i].cfg.Scope) > scopeRank(compiled[j].cfg.Scope)
	})
	rl.rules = compiled
}

func scopeRank(scope string) int {
	switch scope {
	case "path":
		return 3
	case "site":
		return 2
	default:
		return 1
	}
}

// Enabled reports whether 17C.3 rate limiting is active.
func (rl *RateLimiter) Enabled() bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	return rl.enabled && len(rl.rules) > 0
}

// Evaluate checks all matching rules in a single pass and returns the strictest action.
func (rl *RateLimiter) Evaluate(req RateRequest) RateDecision {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	if !rl.enabled || len(rl.rules) == 0 || req.Whitelisted || req.VerifiedGoodBot {
		return RateDecision{Action: RateActionAllow}
	}
	rl.evaluatedTotal++
	now := rl.nowFn()
	if now.Sub(rl.lastGC) > time.Minute {
		rl.gcLocked(now)
		rl.lastGC = now
	}

	ipKey := rl.normalizeIPLocked(req.IP)
	best := RateDecision{Action: RateActionAllow}

	for i := range rl.rules {
		rule := &rl.rules[i]
		if !rule.matchesPath(req.Path) || rule.isExemptIP(req.IP) {
			continue
		}
		dimKey := buildDimensionKey(rule.cfg.Dimension, req.SiteID, ipKey, req.SessionID, req.Path)
		if dimKey == "" {
			continue
		}
		fullKey := rule.cfg.Name + "|" + dimKey

		// 1. Check active penalty first.
		if pen, ok := rl.penalties[fullKey]; ok {
			if now.Before(pen.expiresAt) {
				// 17C.3.4: valid human token skips challenge enforcement, but still
				// falls through to count toward higher staircase tiers (ban/block).
				if !(pen.action == RateActionChallenge && req.HumanTokenValid) {
					pen.hits++
					if pen.logIndex >= 0 && pen.logIndex < len(rl.logs) {
						rl.logs[pen.logIndex].Hits = pen.hits
					}
					ttlLeft := int(pen.expiresAt.Sub(now).Seconds())
					if ttlLeft < 1 {
						ttlLeft = 1
					}
					cand := RateDecision{
						Action:       pen.action,
						RuleName:     rule.cfg.Name,
						Dimension:    rule.cfg.Dimension,
						KeyHash:      hashKey(dimKey),
						ActionTTLSec: ttlLeft,
						Detail:       pen.detail,
						ObserveOnly:  rl.observeOnly || rule.cfg.ObserveOnly,
					}
					if cand.ObserveOnly && cand.Action != RateActionAllow {
						cand.Action = RateActionObserve
					}
					if actionSeverity(cand.Action) > actionSeverity(best.Action) {
						best = cand
					}
					continue
				}
			} else {
				// Expired penalty: mark log expired and remove.
				if pen.logIndex >= 0 && pen.logIndex < len(rl.logs) && rl.logs[pen.logIndex].Status == "active" {
					rl.logs[pen.logIndex].Status = "expired"
				}
				delete(rl.penalties, fullKey)
			}
		}

		// 2. Record this request once in the fixed-memory O(1) ring counter.
		c, ok := rl.counters[fullKey]
		if !ok {
			if len(rl.counters) >= maxRateTrackedKeys {
				rl.gcLocked(now)
			}
			if len(rl.counters) >= maxRateTrackedKeys {
				// Fail-closed under distributed botnet table saturation: issue protective
				// challenge/limit instead of silently letting flood traffic bypass rate limits.
				if !req.HumanTokenValid {
					fallbackAct := RateActionChallenge
					if rl.observeOnly || rule.cfg.ObserveOnly {
						fallbackAct = RateActionObserve
					}
					cand := RateDecision{
						Action:      fallbackAct,
						RuleName:    rule.cfg.Name,
						Dimension:   rule.cfg.Dimension,
						KeyHash:     hashKey(dimKey),
						Detail:      fmt.Sprintf("高频追踪表饱和（%d），触发保护性校验 → %s", maxRateTrackedKeys, rule.cfg.Name),
						ObserveOnly: rl.observeOnly || rule.cfg.ObserveOnly,
					}
					if actionSeverity(cand.Action) > actionSeverity(best.Action) {
						best = cand
					}
				}
				continue
			}
			c = &ringCounter{bucketSec: rule.bucketSec}
			rl.counters[fullKey] = c
		}
		c.record(now, rule.bucketSec)

		// 3. Evaluate all steps (single or staircase) and pick the strictest triggered step.
		var triggered *config.RateLimitStep
		var triggeredCount int
		for sIdx := range rule.steps {
			st := &rule.steps[sIdx]
			cnt := c.countWithin(now, st.WindowSec)
			if RateAction(st.Action) == RateActionThrottle {
				if rl.throttleExceededLocked(fullKey, st, now) {
					if triggered == nil || actionSeverity(RateAction(st.Action)) >= actionSeverity(RateAction(triggered.Action)) {
						triggered = st
						triggeredCount = cnt
					}
				}
				continue
			}
			if cnt > st.Threshold {
				if triggered == nil || actionSeverity(RateAction(st.Action)) >= actionSeverity(RateAction(triggered.Action)) {
					triggered = st
					triggeredCount = cnt
				}
			}
		}

		if triggered == nil {
			continue
		}

		act := RateAction(triggered.Action)
		// 17C.3.4: valid human token skips challenge, never skips ban/block.
		if act == RateActionChallenge && req.HumanTokenValid {
			continue
		}

		observeOnly := rl.observeOnly || rule.cfg.ObserveOnly || act == RateActionObserve
		ttlSec := triggered.ActionTTLSec
		if ttlSec <= 0 {
			ttlSec = 600
		}
		if act == RateActionBan && ttlSec > rl.maxBanTTLSec {
			ttlSec = rl.maxBanTTLSec
		}

		detail := formatRateDetail(triggered.WindowSec, triggeredCount, rule.cfg.Name, act, ttlSec)
		banCapReached := false

		if !observeOnly && (act == RateActionBan || act == RateActionChallenge) {
			if len(rl.penalties) >= rl.maxBanEntries {
				// 4.2 hard boundary: when cap reached, alert without silent eviction or adding.
				banCapReached = true
				rl.banCapReachedTotal++
			} else {
				logIdx := rl.appendLogLocked(RateLogEntry{
					SiteID:      req.SiteID,
					RuleName:    rule.cfg.Name,
					IP:          ipKey,
					Path:        req.Path,
					Key:         fullKey,
					Action:      act,
					Detail:      detail,
					Hits:        1,
					StartedAt:   now,
					ExpiresAt:   now.Add(time.Duration(ttlSec) * time.Second),
					TriggeredAt: now,
					Status:      "active",
				})
				rl.penalties[fullKey] = &activePenalty{
					key:       fullKey,
					siteID:    req.SiteID,
					ip:        ipKey,
					path:      req.Path,
					ruleName:  rule.cfg.Name,
					action:    act,
					detail:    detail,
					startedAt: now,
					expiresAt: now.Add(time.Duration(ttlSec) * time.Second),
					hits:      1,
					logIndex:  logIdx,
				}
			}
		} else {
			rl.appendLogLocked(RateLogEntry{
				SiteID:      req.SiteID,
				RuleName:    rule.cfg.Name,
				IP:          ipKey,
				Path:        req.Path,
				Key:         fullKey,
				Action:      act,
				Detail:      detail,
				Hits:        1,
				StartedAt:   now,
				ExpiresAt:   now.Add(time.Duration(ttlSec) * time.Second),
				TriggeredAt: now,
				Status:      "active",
			})
		}

		effectiveAct := act
		if observeOnly {
			effectiveAct = RateActionObserve
		}
		cand := RateDecision{
			Action:        effectiveAct,
			RuleName:      rule.cfg.Name,
			Dimension:     rule.cfg.Dimension,
			KeyHash:       hashKey(dimKey),
			Count:         triggeredCount,
			Threshold:     triggered.Threshold,
			WindowSec:     triggered.WindowSec,
			ActionTTLSec:  ttlSec,
			Detail:        detail,
			ObserveOnly:   observeOnly,
			BanCapReached: banCapReached,
		}
		if actionSeverity(cand.Action) > actionSeverity(best.Action) {
			best = cand
		}
	}
	if best.Action != RateActionAllow {
		rl.triggeredTotal[best.Action]++
	}
	return best
}

func (rl *RateLimiter) throttleExceededLocked(key string, st *config.RateLimitStep, now time.Time) bool {
	ratePerSec := float64(st.Threshold) / float64(st.WindowSec)
	if ratePerSec <= 0 {
		ratePerSec = 1
	}
	capTokens := float64(st.Threshold)
	b, ok := rl.buckets[key]
	if !ok {
		if len(rl.buckets) >= maxRateTrackedKeys {
			rl.gcLocked(now)
			if len(rl.buckets) >= maxRateTrackedKeys {
				return true
			}
		}
		b = &tokenBucket{tokens: capTokens, lastFill: now}
		rl.buckets[key] = b
	}
	elapsed := now.Sub(b.lastFill).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * ratePerSec
		if b.tokens > capTokens {
			b.tokens = capTokens
		}
		b.lastFill = now
	}
	if b.tokens < 1 {
		return true
	}
	b.tokens -= 1
	return false
}

// ListLogs returns recent rate-limit logs (newest first).
func (rl *RateLimiter) ListLogs(siteID, ipFilter string, limit int) []RateLogEntry {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := rl.nowFn()
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	out := make([]RateLogEntry, 0, min(limit, len(rl.logs)))
	for i := len(rl.logs) - 1; i >= 0 && len(out) < limit; i-- {
		e := rl.logs[i]
		if e.Status == "active" && now.After(e.ExpiresAt) {
			e.Status = "expired"
		}
		if siteID != "" && e.SiteID != siteID {
			continue
		}
		if ipFilter != "" && e.IP != ipFilter {
			continue
		}
		out = append(out, e)
	}
	return out
}

// UnbanByIP lifts all active penalties for the given IP (or IPv6 /64 prefix) immediately (17C.3.6).
func (rl *RateLimiter) UnbanByIP(ip netip.Addr) int {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	target := rl.normalizeIPLocked(ip)
	removed := 0
	for k, pen := range rl.penalties {
		if pen.ip == target {
			if pen.logIndex >= 0 && pen.logIndex < len(rl.logs) {
				rl.logs[pen.logIndex].Status = "unbanned"
			}
			delete(rl.penalties, k)
			delete(rl.counters, k)
			removed++
		}
	}
	rl.unbannedTotal += int64(removed)
	return removed
}

// UnbanKey lifts a specific penalty by its composite key.
func (rl *RateLimiter) UnbanKey(key string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	pen, ok := rl.penalties[key]
	if !ok {
		return false
	}
	if pen.logIndex >= 0 && pen.logIndex < len(rl.logs) {
		rl.logs[pen.logIndex].Status = "unbanned"
	}
	delete(rl.penalties, key)
	delete(rl.counters, key)
	rl.unbannedTotal++
	return true
}

// UnbanAll lifts all active penalties (17C.3.6).
func (rl *RateLimiter) UnbanAll() int {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	n := len(rl.penalties)
	for k, pen := range rl.penalties {
		if pen.logIndex >= 0 && pen.logIndex < len(rl.logs) {
			rl.logs[pen.logIndex].Status = "unbanned"
		}
		delete(rl.penalties, k)
		delete(rl.counters, k)
	}
	rl.unbannedTotal += int64(n)
	return n
}

// Stats returns a point-in-time snapshot of rate limiter metrics for Prometheus/admin APIs.
func (rl *RateLimiter) Stats() RateLimiterStats {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := rl.nowFn()
	active := 0
	for _, pen := range rl.penalties {
		if now.Before(pen.expiresAt) {
			active++
		}
	}
	triggered := make(map[RateAction]int64, len(rl.triggeredTotal))
	for k, v := range rl.triggeredTotal {
		triggered[k] = v
	}
	return RateLimiterStats{
		Enabled:            rl.enabled,
		RulesCount:         len(rl.rules),
		TrackedKeys:        len(rl.counters) + len(rl.buckets),
		ActivePenalties:    active,
		BanCap:             rl.maxBanEntries,
		EvaluatedTotal:     rl.evaluatedTotal,
		TriggeredTotal:     triggered,
		BanCapReachedTotal: rl.banCapReachedTotal,
		UnbannedTotal:      rl.unbannedTotal,
	}
}

func (rl *RateLimiter) appendLogLocked(e RateLogEntry) int {
	rl.nextLogID++
	e.ID = fmt.Sprintf("rl-%d", rl.nextLogID)
	if len(rl.logs) >= maxRateLogEntries {
		// Ring shift: drop oldest quarter to keep amortized O(1).
		drop := maxRateLogEntries / 4
		rl.logs = append([]RateLogEntry(nil), rl.logs[drop:]...)
		for _, p := range rl.penalties {
			p.logIndex -= drop
		}
	}
	rl.logs = append(rl.logs, e)
	return len(rl.logs) - 1
}

func (rl *RateLimiter) gcLocked(now time.Time) {
	for k, pen := range rl.penalties {
		if now.After(pen.expiresAt) {
			if pen.logIndex >= 0 && pen.logIndex < len(rl.logs) && rl.logs[pen.logIndex].Status == "active" {
				rl.logs[pen.logIndex].Status = "expired"
			}
			delete(rl.penalties, k)
		}
	}
	for k, c := range rl.counters {
		if now.Sub(c.lastSeen) > 10*time.Minute {
			delete(rl.counters, k)
		}
	}
	for k, b := range rl.buckets {
		if now.Sub(b.lastFill) > 10*time.Minute {
			delete(rl.buckets, k)
		}
	}
}

func (rl *RateLimiter) normalizeIPLocked(ip netip.Addr) string {
	if !ip.IsValid() {
		return ""
	}
	u := ip.Unmap()
	if u.Is6() {
		return netip.PrefixFrom(u, rl.ipv6PrefixLen).Masked().String()
	}
	return u.String()
}

func (r *compiledRule) matchesPath(path string) bool {
	if r.cfg.PathPattern == "" {
		return true
	}
	switch r.cfg.PathMatch {
	case "regex":
		return r.pathRe != nil && r.pathRe.MatchString(path)
	case "prefix":
		return strings.HasPrefix(path, r.cfg.PathPattern)
	default:
		return path == r.cfg.PathPattern
	}
}

func (r *compiledRule) isExemptIP(ip netip.Addr) bool {
	if !ip.IsValid() || len(r.exemptNets) == 0 {
		return false
	}
	u := ip.Unmap()
	for _, p := range r.exemptNets {
		if p.Contains(u) {
			return true
		}
	}
	return false
}

func buildDimensionKey(dim, siteID, ipKey, sessionID, path string) string {
	switch dim {
	case "ip":
		return ipKey
	case "session":
		if sessionID != "" {
			return "sid:" + sessionID
		}
		return "ip:" + ipKey
	case "ip+path":
		return ipKey + "|" + path
	case "session+path":
		if sessionID != "" {
			return "sid:" + sessionID + "|" + path
		}
		return "ip:" + ipKey + "|" + path
	case "path":
		return siteID + "|" + path
	case "global":
		return "global:" + siteID
	default:
		return ipKey
	}
}

func maxWindowSec(steps []config.RateLimitStep) int {
	m := 1
	for _, s := range steps {
		if s.WindowSec > m {
			m = s.WindowSec
		}
	}
	return m
}

func formatRateDetail(windowSec, count int, ruleName string, act RateAction, ttlSec int) string {
	actDesc := string(act)
	switch act {
	case RateActionChallenge:
		actDesc = fmt.Sprintf("强制人机验证 %d 分钟", maxInt(ttlSec/60, 1))
	case RateActionBan:
		actDesc = fmt.Sprintf("临时封禁 %d 秒", ttlSec)
	case RateActionBlock:
		actDesc = "拦截"
	case RateActionThrottle:
		actDesc = "限速"
	case RateActionObserve:
		actDesc = "仅观察"
	}
	return fmt.Sprintf("%d 秒内访问了 %d 次，命中 %s → %s", windowSec, count, ruleName, actDesc)
}

func hashKey(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:12])
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
