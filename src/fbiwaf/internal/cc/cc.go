package cc

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	ccShardCount        = 64
	ccShardMask         = ccShardCount - 1
	maxTrackedPerShard  = 2048 // 131,072 total tracked IPs across 64 shards
	maxBansPerShard     = 2048 // 131,072 total bans across 64 shards
	ticketShardCount    = 16
	ticketShardMask     = ticketShardCount - 1
	maxTicketsPerShard  = 4096 // 65,536 single-use nonces tracked for anti-replay
	qpsRingSlots        = 8
	autoUnderAttackHold = 120 * time.Second
)

// Config mirrors the site-level and global Anti-CC defense knobs.
// Zero values retain safe backward-compatible defaults.
type Config struct {
	RPS                 int
	Burst               int
	Window              time.Duration
	AutoBan             time.Duration
	MaxBan              time.Duration // cap for exponential escalating bans (default 24h)
	Challenge           time.Duration
	Secret              []byte
	UnderAttack         bool // manual under-attack shield (challenge unverified traffic)
	AutoUnderAttackRPS  int  // auto-activate under-attack shield when live QPS >= threshold (0 = off)
	AdaptiveDifficulty  bool // dynamically scale PoW difficulty 3 -> 4 -> 5 under flood
	MaxConnsPerIP       int  // per-IP concurrent in-flight connection / Slowloris limit (0 = off)
	ErrorFloodThreshold int  // 4xx/5xx errors per 10s triggering scanner auto-ban (0 = off)
	HotURIRPS           int  // per-IP RPS cap on a single normalized URI path (0 = off)
	SubnetRPS           int  // /24 (IPv4) or /64 (IPv6) aggregated RPS cap (0 = off)
	EscalatingBan       bool // double auto-ban duration on repeat offenses within 1h
	StaticBypass        bool // exempt static asset extensions from aggressive CC counters
}

type ccParams struct {
	secret              []byte
	rps                 int
	burst               int
	window              time.Duration
	banSec              int
	maxBanSec           int
	chalTTL             time.Duration
	underAttack         bool
	autoUnderAttackRPS  int
	adaptiveDifficulty  bool
	maxConnsPerIP       int
	errorFloodThreshold int
	hotURIRPS           int
	subnetRPS           int
	escalatingBan       bool
	staticBypass        bool
}

// swBucket is a 32-byte O(1) weighted sliding-window counter.
// It eliminates fixed-window 2x boundary bursts without storing timestamp slices.
type swBucket struct {
	window int64 // current window index (unixSec / spanSec)
	cur    int32 // hits in current window
	prev   int32 // hits in immediately preceding window
	last   int64 // unix seconds of last hit
}

func (b *swBucket) addAndEstimate(nowNano int64, spanSec int64) float64 {
	if spanSec <= 0 {
		spanSec = 1
	}
	nowSec := nowNano / 1e9
	win := nowSec / spanSec
	if b.window == 0 {
		b.window = win
		b.cur = 1
		b.prev = 0
		b.last = nowSec
		return 1
	}
	diff := win - b.window
	if diff == 1 {
		b.prev = b.cur
		b.cur = 1
		b.window = win
	} else if diff > 1 || diff < 0 {
		b.prev = 0
		b.cur = 1
		b.window = win
	} else {
		b.cur++
	}
	b.last = nowSec
	spanNano := spanSec * 1e9
	elapsed := nowNano - win*spanNano
	if elapsed < 0 {
		elapsed = 0
	}
	if elapsed > spanNano {
		elapsed = spanNano
	}
	weight := 1.0 - float64(elapsed)/float64(spanNano)
	return float64(b.prev)*weight + float64(b.cur)
}

type banRecord struct {
	until    time.Time
	reason   string
	offenses int
}

type offenseRecord struct {
	count int
	last  int64 // unix seconds
}

type ccShard struct {
	mu       sync.Mutex
	buckets  map[string]*swBucket
	errWin   map[string]*swBucket
	uriWin   map[string]*swBucket
	bans     map[string]*banRecord
	offenses map[string]offenseRecord
	conns    map[string]int32
	lastGC   int64
}

type ticketShard struct {
	mu     sync.Mutex
	used   map[string]int64 // nonce -> expiry unix ms
	lastGC int64
}

type qpsSlot struct {
	sec   atomic.Int64
	count atomic.Int64
}

// CCStats holds rich runtime telemetry for observability and console dashboards.
type CCStats struct {
	Limited            int64 `json:"limited"`
	Banned             int64 `json:"banned"`
	ChallengePassed    int64 `json:"challenge_passed"`
	TrackedClients     int   `json:"tracked_clients"`
	ActiveBans         int   `json:"active_bans"`
	ActiveConns        int64 `json:"active_conns"`
	ConnRejected       int64 `json:"conn_rejected"`
	ErrorFloodBans     int64 `json:"error_flood_bans"`
	HotURILimited      int64 `json:"hot_uri_limited"`
	SubnetLimited      int64 `json:"subnet_limited"`
	TicketReplayDenied int64 `json:"ticket_replay_denied"`
	CurrentQPS         int64 `json:"current_qps"`
	UnderAttack        bool  `json:"under_attack"`
	AutoUnderAttack    bool  `json:"auto_under_attack"`
	CurrentDifficulty  int   `json:"current_difficulty"`
}

// Manager implements a 64-shard lock-striped adaptive Anti-CC defense engine:
// weighted sliding-window rate control, exponential escalating bans, /24 & /64
// subnet flood aggregation, Slowloris concurrent-connection limiting, 4xx/5xx
// scanner error-flood defense, hot-URI cache-busting detection, adaptive
// under-attack shield, and anti-replay PoW browser challenges.
type Manager struct {
	params           atomic.Pointer[ccParams]
	shards           [ccShardCount]ccShard
	ticketShards     [ticketShardCount]ticketShard
	qpsRing          [qpsRingSlots]qpsSlot
	manualAttack     atomic.Bool
	autoAttackUntil  atomic.Int64 // unix nano
	hits             atomic.Int64
	blocked          atomic.Int64
	chalPass         atomic.Int64
	activeConns      atomic.Int64
	connRejected     atomic.Int64
	errorFloodBans   atomic.Int64
	hotURILimited    atomic.Int64
	subnetLimited    atomic.Int64
	replayDenied     atomic.Int64
}

func normalizeConfig(c Config, prevSecret []byte) *ccParams {
	if c.RPS <= 0 {
		c.RPS = 100
	}
	if c.Burst <= 0 {
		c.Burst = c.RPS * 2
	}
	if c.Window <= 0 {
		c.Window = 10 * time.Second
	}
	if c.Challenge <= 0 {
		c.Challenge = 30 * time.Minute
	}
	banSec := int(c.AutoBan / time.Second)
	if banSec < 0 {
		banSec = 0
	}
	maxBanSec := int(c.MaxBan / time.Second)
	if maxBanSec <= 0 {
		maxBanSec = 86400
	}
	if banSec > maxBanSec {
		maxBanSec = banSec
	}
	var sec []byte
	if len(c.Secret) > 0 {
		sec = append([]byte(nil), c.Secret...)
	} else if len(prevSecret) > 0 {
		sec = append([]byte(nil), prevSecret...)
	} else {
		sec = make([]byte, 32)
		if _, err := rand.Read(sec); err != nil {
			panic("cc: secure random unavailable")
		}
	}
	return &ccParams{
		secret:              sec,
		rps:                 c.RPS,
		burst:               c.Burst,
		window:              c.Window,
		banSec:              banSec,
		maxBanSec:           maxBanSec,
		chalTTL:             c.Challenge,
		underAttack:         c.UnderAttack,
		autoUnderAttackRPS:  c.AutoUnderAttackRPS,
		adaptiveDifficulty:  c.AdaptiveDifficulty,
		maxConnsPerIP:       c.MaxConnsPerIP,
		errorFloodThreshold: c.ErrorFloodThreshold,
		hotURIRPS:           c.HotURIRPS,
		subnetRPS:           c.SubnetRPS,
		escalatingBan:       c.EscalatingBan,
		staticBypass:        c.StaticBypass,
	}
}

// New builds a 64-shard Anti-CC manager.
func New(c Config) *Manager {
	m := &Manager{}
	p := normalizeConfig(c, nil)
	m.params.Store(p)
	m.manualAttack.Store(p.underAttack)
	nowSec := time.Now().Unix()
	for i := range m.shards {
		m.shards[i] = ccShard{
			buckets:  make(map[string]*swBucket),
			errWin:   make(map[string]*swBucket),
			uriWin:   make(map[string]*swBucket),
			bans:     make(map[string]*banRecord),
			offenses: make(map[string]offenseRecord),
			conns:    make(map[string]int32),
			lastGC:   nowSec,
		}
	}
	for i := range m.ticketShards {
		m.ticketShards[i] = ticketShard{
			used:   make(map[string]int64),
			lastGC: nowSec,
		}
	}
	return m
}

// Verdict is the rate-limit outcome.
type Verdict int

const (
	Allow Verdict = iota
	Limit
	Ban
	ChallengePass
)

func shardIdx(key string) int {
	var h uint32 = 2166136261
	for i := 0; i < len(key); i++ {
		h ^= uint32(key[i])
		h *= 16777619
	}
	return int(h & ccShardMask)
}

func ticketShardIdx(nonce string) int {
	var h uint32 = 2166136261
	for i := 0; i < len(nonce); i++ {
		h ^= uint32(nonce[i])
		h *= 16777619
	}
	return int(h & ticketShardMask)
}

func (m *Manager) recordQPS(now time.Time, p *ccParams) int64 {
	sec := now.Unix()
	slot := &m.qpsRing[sec%qpsRingSlots]
	var cur int64
	if slot.sec.Load() != sec {
		slot.sec.Store(sec)
		slot.count.Store(1)
		cur = 1
	} else {
		cur = slot.count.Add(1)
	}
	if p.autoUnderAttackRPS > 0 && cur >= int64(p.autoUnderAttackRPS) {
		m.autoAttackUntil.Store(now.Add(autoUnderAttackHold).UnixNano())
	}
	return cur
}

// CurrentQPS returns the smoothed real-time requests/sec seen by this manager.
func (m *Manager) CurrentQPS() int64 {
	nowSec := time.Now().Unix()
	var total, active int64
	for i := range m.qpsRing {
		s := m.qpsRing[i].sec.Load()
		if s == nowSec || s == nowSec-1 || s == nowSec-2 {
			total += m.qpsRing[i].count.Load()
			active++
		}
	}
	if active == 0 {
		return 0
	}
	return total / active
}

// SetUnderAttack toggles manual under-attack shield mode at runtime.
func (m *Manager) SetUnderAttack(on bool) {
	m.manualAttack.Store(on)
	if !on {
		m.autoAttackUntil.Store(0)
	}
}

// UnderAttack reports whether manual or auto under-attack shield is currently active.
func (m *Manager) UnderAttack() bool {
	if m.manualAttack.Load() {
		return true
	}
	until := m.autoAttackUntil.Load()
	return until > 0 && time.Now().UnixNano() < until
}

// StaticBypass reports whether static asset bypass is enabled.
func (m *Manager) StaticBypass() bool {
	return m.params.Load().staticBypass
}

// CurrentDifficulty returns the active PoW leading-zero hex difficulty (3..5).
// In normal conditions it always returns ChallengeDifficulty (3).
func (m *Manager) CurrentDifficulty() int {
	p := m.params.Load()
	if !p.adaptiveDifficulty {
		return ChallengeDifficulty
	}
	under := m.UnderAttack()
	qps := m.CurrentQPS()
	if p.autoUnderAttackRPS > 0 && qps >= int64(p.autoUnderAttackRPS)*3 {
		return 5
	}
	if under || (p.autoUnderAttackRPS > 0 && qps >= int64(p.autoUnderAttackRPS)) {
		return 4
	}
	return ChallengeDifficulty
}

// Check classifies one request from the given address.
func (m *Manager) Check(ip netip.Addr, token string, verified bool) Verdict {
	key := ip.Unmap().String()
	now := time.Now()
	p := m.params.Load()
	m.recordQPS(now, p)
	okTok := verified && m.validTokenWithParams(p, key, token, now)
	return m.checkKey(key, ip, okTok, now, true, p)
}

// IsBanned reports whether the address (or its subnet) is currently banned.
func (m *Manager) IsBanned(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	now := time.Now()
	key := ip.Unmap().String()
	sh := &m.shards[shardIdx(key)]
	sh.mu.Lock()
	rec, ok := sh.bans[key]
	banned := ok && now.Before(rec.until)
	if ok && !banned {
		delete(sh.bans, key)
	}
	sh.mu.Unlock()
	return banned
}

func (m *Manager) checkKey(key string, ip netip.Addr, verified bool, now time.Time, autoBan bool, p *ccParams) Verdict {
	nowNano := now.UnixNano()
	nowSec := nowNano / 1e9
	sh := &m.shards[shardIdx(key)]
	sh.mu.Lock()

	if nowSec-sh.lastGC > 60 {
		sh.gcLocked(now, nowSec)
		sh.lastGC = nowSec
	}

	if rec, ok := sh.bans[key]; ok {
		if now.Before(rec.until) {
			sh.mu.Unlock()
			m.blocked.Add(1)
			return Ban
		}
		delete(sh.bans, key)
	}

	if verified {
		sh.mu.Unlock()
		m.chalPass.Add(1)
		return ChallengePass
	}

	// Under-Attack shield: unverified clients are challenged immediately.
	if autoBan && (m.manualAttack.Load() || (m.autoAttackUntil.Load() > nowNano)) {
		sh.mu.Unlock()
		m.hits.Add(1)
		return Limit
	}

	b, ok := sh.buckets[key]
	if !ok {
		if len(sh.buckets) >= maxTrackedPerShard {
			sh.gcLocked(now, nowSec)
			if len(sh.buckets) >= maxTrackedPerShard {
				sh.mu.Unlock()
				m.hits.Add(1)
				return Limit // fail-closed under spoofed-IP saturation
			}
		}
		b = &swBucket{}
		sh.buckets[key] = b
	}
	est := b.addAndEstimate(nowNano, 1)
	if est > float64(p.rps) {
		m.hits.Add(1)
		if est > float64(p.rps+p.burst) {
			if autoBan && p.banSec > 0 {
				sh.installBanLocked(key, now, nowSec, p, "rate_burst")
			}
			sh.mu.Unlock()
			m.blocked.Add(1)
			return Ban
		}
		sh.mu.Unlock()
		return Limit
	}
	sh.mu.Unlock()

	// Subnet aggregation defense (/24 IPv4, /64 IPv6) defeats distributed residential botnets.
	if p.subnetRPS > 0 && ip.IsValid() {
		if v := m.checkSubnet(ip, now, nowNano, nowSec, p); v != Allow {
			return v
		}
	}
	return Allow
}

func subnetKey(ip netip.Addr) string {
	u := ip.Unmap()
	if u.Is4() {
		return "net:" + netip.PrefixFrom(u, 24).Masked().String()
	}
	if u.Is6() {
		return "net:" + netip.PrefixFrom(u, 64).Masked().String()
	}
	return ""
}

func (m *Manager) checkSubnet(ip netip.Addr, now time.Time, nowNano, nowSec int64, p *ccParams) Verdict {
	sk := subnetKey(ip)
	if sk == "" {
		return Allow
	}
	sh := &m.shards[shardIdx(sk)]
	sh.mu.Lock()
	b, ok := sh.buckets[sk]
	if !ok {
		if len(sh.buckets) >= maxTrackedPerShard {
			sh.gcLocked(now, nowSec)
			if len(sh.buckets) >= maxTrackedPerShard {
				sh.mu.Unlock()
				m.subnetLimited.Add(1)
				m.hits.Add(1)
				return Limit
			}
		}
		b = &swBucket{}
		sh.buckets[sk] = b
	}
	est := b.addAndEstimate(nowNano, 1)
	sh.mu.Unlock()
	if est > float64(p.subnetRPS) {
		m.subnetLimited.Add(1)
		m.hits.Add(1)
		return Limit
	}
	return Allow
}

// AcquireConn increments the active in-flight request counter for ip.
// Returns false when MaxConnsPerIP is exceeded (Slowloris / connection-exhaustion defense).
func (m *Manager) AcquireConn(ip netip.Addr) bool {
	p := m.params.Load()
	if p.maxConnsPerIP <= 0 || !ip.IsValid() {
		return true
	}
	key := ip.Unmap().String()
	sh := &m.shards[shardIdx(key)]
	sh.mu.Lock()
	cur := sh.conns[key]
	if int(cur) >= p.maxConnsPerIP {
		sh.mu.Unlock()
		m.connRejected.Add(1)
		return false
	}
	sh.conns[key] = cur + 1
	sh.mu.Unlock()
	m.activeConns.Add(1)
	return true
}

// ReleaseConn decrements the active in-flight request counter for ip.
func (m *Manager) ReleaseConn(ip netip.Addr) {
	p := m.params.Load()
	if p.maxConnsPerIP <= 0 || !ip.IsValid() {
		return
	}
	key := ip.Unmap().String()
	sh := &m.shards[shardIdx(key)]
	sh.mu.Lock()
	if cur := sh.conns[key]; cur > 1 {
		sh.conns[key] = cur - 1
	} else {
		delete(sh.conns, key)
	}
	sh.mu.Unlock()
	m.activeConns.Add(-1)
}

// RecordStatus tracks 4xx/5xx error bursts (400/403/404/405/500/502/503) to detect
// directory scanners and random-URL cache-busting CC floods. Returns true if an
// automatic ban was triggered.
func (m *Manager) RecordStatus(ip netip.Addr, status int) bool {
	p := m.params.Load()
	if p.errorFloodThreshold <= 0 || !ip.IsValid() {
		return false
	}
	if status != 400 && status != 403 && status != 404 && status != 405 && status < 500 {
		return false
	}
	now := time.Now()
	nowNano := now.UnixNano()
	nowSec := nowNano / 1e9
	key := ip.Unmap().String()
	sh := &m.shards[shardIdx(key)]
	sh.mu.Lock()
	b, ok := sh.errWin[key]
	if !ok {
		if len(sh.errWin) >= maxTrackedPerShard {
			sh.gcLocked(now, nowSec)
		}
		if len(sh.errWin) < maxTrackedPerShard {
			b = &swBucket{}
			sh.errWin[key] = b
		}
	}
	if b == nil {
		sh.mu.Unlock()
		return false
	}
	est := b.addAndEstimate(nowNano, 10)
	if est > float64(p.errorFloodThreshold) {
		if p.banSec > 0 {
			sh.installBanLocked(key, now, nowSec, p, "error_flood")
		}
		sh.mu.Unlock()
		m.errorFloodBans.Add(1)
		m.blocked.Add(1)
		return true
	}
	sh.mu.Unlock()
	return false
}

// CheckURI checks per-IP requests/sec targeting a single normalized URI path
// (ignoring random query strings like /?_=12345 used by cache-busting CC floods).
func (m *Manager) CheckURI(ip netip.Addr, reqPath string) Verdict {
	p := m.params.Load()
	if p.hotURIRPS <= 0 || !ip.IsValid() {
		return Allow
	}
	cleanPath := reqPath
	if idx := strings.IndexByte(cleanPath, '?'); idx >= 0 {
		cleanPath = cleanPath[:idx]
	}
	if len(cleanPath) > 96 {
		cleanPath = cleanPath[:96]
	}
	now := time.Now()
	nowNano := now.UnixNano()
	nowSec := nowNano / 1e9
	key := ip.Unmap().String() + "|" + cleanPath
	sh := &m.shards[shardIdx(key)]
	sh.mu.Lock()
	b, ok := sh.uriWin[key]
	if !ok {
		if len(sh.uriWin) >= maxTrackedPerShard {
			sh.gcLocked(now, nowSec)
			if len(sh.uriWin) >= maxTrackedPerShard {
				sh.mu.Unlock()
				m.hotURILimited.Add(1)
				m.hits.Add(1)
				return Limit
			}
		}
		b = &swBucket{}
		sh.uriWin[key] = b
	}
	est := b.addAndEstimate(nowNano, 1)
	sh.mu.Unlock()
	if est > float64(p.hotURIRPS) {
		m.hotURILimited.Add(1)
		m.hits.Add(1)
		return Limit
	}
	return Allow
}

func (sh *ccShard) installBanLocked(key string, now time.Time, nowSec int64, p *ccParams, reason string) {
	if _, exists := sh.bans[key]; !exists && len(sh.bans) >= maxBansPerShard {
		sh.gcLocked(now, nowSec)
		if len(sh.bans) >= maxBansPerShard {
			return
		}
	}
	off := sh.offenses[key]
	if nowSec-off.last > 3600 {
		off.count = 0
	}
	off.count++
	off.last = nowSec
	sh.offenses[key] = off

	durSec := p.banSec
	if p.escalatingBan && off.count > 1 {
		shift := off.count - 1
		if shift > 6 {
			shift = 6
		}
		durSec = durSec << shift
		if durSec > p.maxBanSec || durSec <= 0 {
			durSec = p.maxBanSec
		}
	}
	sh.bans[key] = &banRecord{
		until:    now.Add(time.Duration(durSec) * time.Second),
		reason:   reason,
		offenses: off.count,
	}
}

func (sh *ccShard) gcLocked(now time.Time, nowSec int64) {
	for k, b := range sh.buckets {
		if nowSec-b.last > 120 {
			delete(sh.buckets, k)
		}
	}
	for k, b := range sh.errWin {
		if nowSec-b.last > 120 {
			delete(sh.errWin, k)
		}
	}
	for k, b := range sh.uriWin {
		if nowSec-b.last > 120 {
			delete(sh.uriWin, k)
		}
	}
	for k, rec := range sh.bans {
		if now.After(rec.until) {
			delete(sh.bans, k)
		}
	}
	for k, off := range sh.offenses {
		if nowSec-off.last > 3600 {
			delete(sh.offenses, k)
		}
	}
}

// IsStaticPath reports whether the path points to a common cacheable static asset.
func IsStaticPath(reqPath string) bool {
	if idx := strings.IndexByte(reqPath, '?'); idx >= 0 {
		reqPath = reqPath[:idx]
	}
	ext := strings.ToLower(path.Ext(reqPath))
	switch ext {
	case ".css", ".js", ".mjs", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".ico", ".svg", ".woff", ".woff2", ".ttf", ".eot", ".map":
		return true
	default:
		return false
	}
}

// IssueToken mints a challenge cookie value bound to the client address.
func (m *Manager) IssueToken(ip netip.Addr, visitor string) string {
	p := m.params.Load()
	exp := time.Now().Add(p.chalTTL).Unix()
	return sign(p.secret, ip.Unmap().String(), visitor, exp)
}

// validToken checks a previously issued challenge token.
func (m *Manager) validToken(ip, token string, now time.Time) bool {
	return m.validTokenWithParams(m.params.Load(), ip, token, now)
}

func (m *Manager) validTokenWithParams(p *ccParams, ip, token string, now time.Time) bool {
	parts := splitToken(token)
	if len(parts) != 3 {
		return false
	}
	exp, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || now.Unix() >= exp {
		return false
	}
	want := sign(p.secret, ip, parts[0], exp)
	return hmac.Equal([]byte(want), []byte(token))
}

// Ban blocks an address for d, used by the console.
func (m *Manager) Ban(ip netip.Addr, d time.Duration) {
	if !ip.IsValid() || d <= 0 {
		return
	}
	key := ip.Unmap().String()
	sh := &m.shards[shardIdx(key)]
	now := time.Now()
	sh.mu.Lock()
	if _, exists := sh.bans[key]; exists || len(sh.bans) < maxBansPerShard {
		sh.bans[key] = &banRecord{until: now.Add(d), reason: "manual", offenses: 1}
	}
	sh.mu.Unlock()
}

// BanInfo is one active ban as listed by the console.
type BanInfo struct {
	IP       string    `json:"ip"`
	Until    time.Time `json:"until"`
	Reason   string    `json:"reason,omitempty"`
	Offenses int       `json:"offenses,omitempty"`
}

// ListBans returns the active bans across all 64 shards, soonest expiry first.
func (m *Manager) ListBans() []BanInfo {
	now := time.Now()
	var out []BanInfo
	for i := range m.shards {
		sh := &m.shards[i]
		sh.mu.Lock()
		for ip, rec := range sh.bans {
			if now.After(rec.until) {
				delete(sh.bans, ip)
				continue
			}
			out = append(out, BanInfo{
				IP:       ip,
				Until:    rec.until,
				Reason:   rec.reason,
				Offenses: rec.offenses,
			})
		}
		sh.mu.Unlock()
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Until.Before(out[j].Until) })
	return out
}

// Unban lifts a ban. It reports whether one was actually present.
func (m *Manager) Unban(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	key := ip.Unmap().String()
	sh := &m.shards[shardIdx(key)]
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if _, ok := sh.bans[key]; !ok {
		return false
	}
	delete(sh.bans, key)
	delete(sh.buckets, key)
	delete(sh.errWin, key)
	delete(sh.offenses, key)
	return true
}

// SetConfig atomically swaps rate-limit knobs without dropping active bans or counters.
func (m *Manager) SetConfig(c Config) {
	prev := m.params.Load()
	var prevSec []byte
	if prev != nil {
		prevSec = prev.secret
	}
	next := normalizeConfig(c, prevSec)
	m.params.Store(next)
	m.manualAttack.Store(next.underAttack)
}

// Stats returns counters for the console (backward-compatible signature).
func (m *Manager) Stats() (limited, banned, passed int64, tracked int) {
	for i := range m.shards {
		sh := &m.shards[i]
		sh.mu.Lock()
		tracked += len(sh.buckets)
		sh.mu.Unlock()
	}
	return m.hits.Load(), m.blocked.Load(), m.chalPass.Load(), tracked
}

// DetailedStats returns full Anti-CC defense telemetry across all 64 shards.
func (m *Manager) DetailedStats() CCStats {
	now := time.Now()
	tracked, activeBans := 0, 0
	for i := range m.shards {
		sh := &m.shards[i]
		sh.mu.Lock()
		tracked += len(sh.buckets)
		for _, rec := range sh.bans {
			if now.Before(rec.until) {
				activeBans++
			}
		}
		sh.mu.Unlock()
	}
	autoActive := m.autoAttackUntil.Load() > now.UnixNano()
	return CCStats{
		Limited:            m.hits.Load(),
		Banned:             m.blocked.Load(),
		ChallengePassed:    m.chalPass.Load(),
		TrackedClients:     tracked,
		ActiveBans:         activeBans,
		ActiveConns:        m.activeConns.Load(),
		ConnRejected:       m.connRejected.Load(),
		ErrorFloodBans:     m.errorFloodBans.Load(),
		HotURILimited:      m.hotURILimited.Load(),
		SubnetLimited:      m.subnetLimited.Load(),
		TicketReplayDenied: m.replayDenied.Load(),
		CurrentQPS:         m.CurrentQPS(),
		UnderAttack:        m.manualAttack.Load() || autoActive,
		AutoUnderAttack:    autoActive,
		CurrentDifficulty:  m.CurrentDifficulty(),
	}
}

func splitToken(t string) []string {
	var out []string
	start := 0
	for i := 0; i < len(t); i++ {
		if t[i] == '.' {
			out = append(out, t[start:i])
			start = i + 1
		}
	}
	out = append(out, t[start:])
	return out
}

func sign(secret []byte, ip, visitor string, exp int64) string {
	mac := hmac.New(sha256.New, secret)
	fmt.Fprintf(mac, "%s|%s|%d", ip, visitor, exp)
	sum := hex.EncodeToString(mac.Sum(nil))[:24]
	return fmt.Sprintf("%s.%d.%s", visitor, exp, sum)
}

// VisitorID derives a stable short id for a client.
func VisitorID(ip netip.Addr, ua string) string {
	mac := hmac.New(sha256.New, []byte("visitor"))
	mac.Write([]byte(ip.Unmap().String()))
	mac.Write([]byte(ua))
	return hex.EncodeToString(mac.Sum(nil))[:10]
}
