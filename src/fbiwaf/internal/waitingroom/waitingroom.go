package waitingroom

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"fbiwaf/internal/config"
)

// StatusPath is the built-in lightweight queue polling endpoint (17C.2.4).
// It is always exempt from waiting room, rate limiting, and rule detection.
const StatusPath = "/__fbi_wr/status"

// Decision classifies the outcome of evaluating a request against the waiting room.
type Decision string

const (
	DecisionBypass       Decision = "BYPASS"        // feature off or exempt path/IP
	DecisionAdmitted     Decision = "ADMITTED"      // active session slot granted or renewed
	DecisionQueued       Decision = "QUEUED"        // waiting in FIFO queue
	DecisionTimedOut     Decision = "TIMED_OUT"     // waited longer than max_wait_sec
	DecisionRejectedFull Decision = "REJECTED_FULL" // queue capacity reached (503)
	DecisionObserve      Decision = "OBSERVE"       // observe_only mode: would queue, but allowed
)

// Result holds the evaluation details for response rendering and evidence logging.
type Result struct {
	Decision        Decision `json:"decision"`
	SessionID       string   `json:"session_id,omitempty"`
	SignedCookie    string   `json:"-"`
	Ticket          int64    `json:"ticket,omitempty"`
	Position        int      `json:"position,omitempty"`
	QueueLen        int      `json:"queue_len"`
	ActiveCount     int      `json:"active_count"`
	EstimatedWaitS  int      `json:"estimated_wait_sec"`
	PollIntervalSec int      `json:"poll_interval_sec"`
	Forged          bool     `json:"forged,omitempty"`
	Reason          string   `json:"reason,omitempty"`
}

// Stats exposes 17C.2.8 metrics and live state for the console and Prometheus.
type Stats struct {
	SiteID         string `json:"site_id"`
	Enabled        bool   `json:"enabled"`
	ObserveOnly    bool   `json:"observe_only"`
	ActiveCount    int    `json:"active_count"`
	MaxActive      int    `json:"max_active_sessions"`
	QueuedCount    int    `json:"queued_count"`
	MaxQueueSize   int    `json:"max_queue_size"`
	PeakActive     int    `json:"peak_active"`
	AdmittedTotal  int64  `json:"admitted_total"`
	QueuedTotal    int64  `json:"queued_total"`
	TimeoutTotal   int64  `json:"timeout_total"`
	RejectedTotal  int64  `json:"rejected_total"`
	BypassTotal    int64  `json:"bypass_total"`
	ForgedTotal    int64  `json:"forged_total"`
	DrainedTotal   int64  `json:"drained_total"`
	AverageWaitSec int64  `json:"average_wait_sec"`
}

type sessionState int

const (
	stateQueued sessionState = iota + 1
	stateAdmitted
)

type session struct {
	id         string
	ipKey      string
	uaHash     string
	state      sessionState
	ticket     int64
	enqueuedAt time.Time
	admittedAt time.Time
	lastActive time.Time
	lastPoll   time.Time
}

type pathMatcher struct {
	raw   string
	regex *regexp.Regexp
}

func compileMatchers(patterns []string) []pathMatcher {
	out := make([]pathMatcher, 0, len(patterns))
	for _, p := range patterns {
		s := strings.TrimSpace(p)
		if s == "" {
			continue
		}
		if strings.HasPrefix(s, "regex:") {
			if re, err := regexp.Compile(strings.TrimPrefix(s, "regex:")); err == nil {
				out = append(out, pathMatcher{raw: s, regex: re})
			}
			continue
		}
		out = append(out, pathMatcher{raw: s})
	}
	return out
}

func (m pathMatcher) match(path string) bool {
	if m.regex != nil {
		return m.regex.MatchString(path)
	}
	if strings.HasSuffix(m.raw, "*") {
		return strings.HasPrefix(path, strings.TrimSuffix(m.raw, "*"))
	}
	return path == m.raw || (m.raw == "/")
}

// Room manages concurrent active sessions and a strict FIFO queue for one site.
type Room struct {
	mu            sync.Mutex
	siteID        string
	cfg           config.WaitingRoomConfig
	secret        []byte
	nowFn         func() time.Time
	scopeMatchers []pathMatcher
	exemptPaths   []pathMatcher
	exemptNets    []netip.Prefix

	sessions     map[string]*session
	active       map[string]*session
	queue        []*session // strictly ordered by ticket ascending
	nextTicket   int64
	lastAdmitAt  time.Time
	admitTokens  float64
	waitSumSec   int64
	waitSamples  int64

	peakActive    int
	admittedTotal int64
	queuedTotal   int64
	timeoutTotal  int64
	rejectedTotal int64
	bypassTotal   int64
	forgedTotal   int64
	drainedTotal  int64
}

// New creates a Waiting Room for a site.
func New(siteID string, cfg config.WaitingRoomConfig, secret []byte) *Room {
	eff := config.EffectiveWaitingRoom(&cfg)
	sec := append([]byte(nil), secret...)
	if len(sec) == 0 {
		sec = make([]byte, 32)
		_, _ = rand.Read(sec)
	}
	r := &Room{
		siteID:      siteID,
		secret:      sec,
		nowFn:       time.Now,
		sessions:    map[string]*session{},
		active:      map[string]*session{},
		lastAdmitAt: time.Now(),
	}
	r.applyConfigLocked(eff)
	return r
}

// SetClock overrides the clock for deterministic tests.
func (r *Room) SetClock(fn func() time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if fn != nil {
		r.nowFn = fn
	} else {
		r.nowFn = time.Now
	}
}

// UpdateConfig hot-reloads configuration while preserving live active sessions and queue.
func (r *Room) UpdateConfig(cfg config.WaitingRoomConfig, secret []byte) {
	eff := config.EffectiveWaitingRoom(&cfg)
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(secret) > 0 {
		r.secret = append([]byte(nil), secret...)
	}
	wasEnabled := r.cfg.Enabled
	r.applyConfigLocked(eff)
	if wasEnabled && !eff.Enabled {
		// 17C.2.7: turning off immediately releases queued visitors.
		r.drainLocked(r.nowFn())
	}
}

func (r *Room) applyConfigLocked(eff config.WaitingRoomConfig) {
	r.cfg = eff
	r.scopeMatchers = compileMatchers(eff.ScopePaths)
	r.exemptPaths = compileMatchers(eff.ExemptPaths)
	r.exemptNets = parsePrefixes(eff.ExemptIPs)
}

func parsePrefixes(list []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(list))
	for _, raw := range list {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			if p, err := netip.ParsePrefix(s); err == nil {
				out = append(out, p.Masked())
			}
		} else if a, err := netip.ParseAddr(s); err == nil {
			a = a.Unmap()
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return out
}

// CookieName returns the configured session cookie name.
func (r *Room) CookieName() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cfg.SessionCookieName
}

// Enabled reports whether the waiting room is active.
func (r *Room) Enabled() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cfg.Enabled
}

// Evaluate processes an incoming business request (never call for StatusPath).
func (r *Room) Evaluate(path string, ip netip.Addr, ua, cookieVal string) Result {
	r.mu.Lock()
	defer r.mu.Unlock()

	now := r.nowFn()
	// Check if the caller's own queued session has already exceeded max_wait_sec
	// before sweepLocked removes timed-out entries, so the caller receives TIMED_OUT (503).
	if cookieVal != "" {
		uaHash := shortHash(ua)
		if sid, ok := r.verifyCookieLocked(cookieVal, uaHash); ok {
			if sess, exists := r.sessions[sid]; exists && sess.state == stateQueued &&
				now.Sub(sess.enqueuedAt) > time.Duration(r.cfg.MaxWaitSec)*time.Second {
				r.removeQueuedLocked(sess.id)
				r.timeoutTotal++
				r.sweepLocked(now)
				r.promoteLocked(now)
				return Result{
					Decision:        DecisionTimedOut,
					SessionID:       sess.id,
					ActiveCount:     len(r.active),
					QueueLen:        len(r.queue),
					PollIntervalSec: r.cfg.QueuePollIntervalSec,
					Reason:          "max_wait_exceeded",
				}
			}
		}
	}
	r.sweepLocked(now)
	r.promoteLocked(now)

	if !r.cfg.Enabled || r.isExemptLocked(path, ip) {
		r.bypassTotal++
		return Result{
			Decision:        DecisionBypass,
			ActiveCount:     len(r.active),
			QueueLen:        len(r.queue),
			PollIntervalSec: r.cfg.QueuePollIntervalSec,
			Reason:          "exempt_or_disabled",
		}
	}

	uaHash := shortHash(ua)
	ipKey := ipKeyOf(ip)
	forged := false

	// 1. Validate existing signed cookie if present.
	if cookieVal != "" {
		sid, ok := r.verifyCookieLocked(cookieVal, uaHash)
		if !ok {
			forged = true
			r.forgedTotal++
		} else if sess, exists := r.sessions[sid]; exists {
			if sess.state == stateAdmitted {
				// Active session: atomically renew lastActive on real business request.
				sess.lastActive = now
				return Result{
					Decision:        DecisionAdmitted,
					SessionID:       sess.id,
					SignedCookie:    cookieVal,
					ActiveCount:     len(r.active),
					QueueLen:        len(r.queue),
					PollIntervalSec: r.cfg.QueuePollIntervalSec,
					Reason:          "active_renewed",
				}
			}
			// Still queued: check timeout.
			if now.Sub(sess.enqueuedAt) > time.Duration(r.cfg.MaxWaitSec)*time.Second {
				r.removeQueuedLocked(sess.id)
				r.timeoutTotal++
				return Result{
					Decision:        DecisionTimedOut,
					SessionID:       sess.id,
					ActiveCount:     len(r.active),
					QueueLen:        len(r.queue),
					PollIntervalSec: r.cfg.QueuePollIntervalSec,
					Reason:          "max_wait_exceeded",
				}
			}
			pos := r.positionLocked(sess.id)
			return Result{
				Decision:        DecisionQueued,
				SessionID:       sess.id,
				SignedCookie:    cookieVal,
				Ticket:          sess.ticket,
				Position:        pos,
				QueueLen:        len(r.queue),
				ActiveCount:     len(r.active),
				EstimatedWaitS:  r.estimateWaitLocked(pos),
				PollIntervalSec: r.cfg.QueuePollIntervalSec,
				Reason:          "already_queued",
			}
		}
	}

	// 2. New session (or expired/forged cookie): enforce per-IP active session cap
	// before slot check when no queue is waiting, preserving strict FIFO when queued.
	if len(r.queue) == 0 {
		r.enforcePerIPCapLocked(ipKey)
	}
	if r.canAdmitImmediatelyLocked(now) {
		sid := newSessionID()
		sess := &session{
			id:         sid,
			ipKey:      ipKey,
			uaHash:     uaHash,
			state:      stateAdmitted,
			admittedAt: now,
			lastActive: now,
		}
		r.sessions[sid] = sess
		r.active[sid] = sess
		r.admittedTotal++
		if len(r.active) > r.peakActive {
			r.peakActive = len(r.active)
		}
		return Result{
			Decision:        DecisionAdmitted,
			SessionID:       sid,
			SignedCookie:    r.signCookieLocked(sid, uaHash),
			ActiveCount:     len(r.active),
			QueueLen:        len(r.queue),
			PollIntervalSec: r.cfg.QueuePollIntervalSec,
			Forged:          forged,
			Reason:          "slot_granted",
		}
	}

	// 3. Slots full: observe_only records without queuing.
	if r.cfg.ObserveOnly {
		return Result{
			Decision:        DecisionObserve,
			ActiveCount:     len(r.active),
			QueueLen:        len(r.queue),
			PollIntervalSec: r.cfg.QueuePollIntervalSec,
			Forged:          forged,
			Reason:          "observe_only",
		}
	}

	// 4. Queue capacity check.
	if len(r.queue) >= r.cfg.MaxQueueSize {
		r.rejectedTotal++
		return Result{
			Decision:        DecisionRejectedFull,
			ActiveCount:     len(r.active),
			QueueLen:        len(r.queue),
			PollIntervalSec: r.cfg.QueuePollIntervalSec,
			Forged:          forged,
			Reason:          "queue_full",
		}
	}

	// 5. Enqueue strictly FIFO.
	r.nextTicket++
	sid := newSessionID()
	sess := &session{
		id:         sid,
		ipKey:      ipKey,
		uaHash:     uaHash,
		state:      stateQueued,
		ticket:     r.nextTicket,
		enqueuedAt: now,
		lastPoll:   now,
	}
	r.sessions[sid] = sess
	r.queue = append(r.queue, sess)
	r.queuedTotal++
	pos := len(r.queue)
	return Result{
		Decision:        DecisionQueued,
		SessionID:       sid,
		SignedCookie:    r.signCookieLocked(sid, uaHash),
		Ticket:          sess.ticket,
		Position:        pos,
		QueueLen:        len(r.queue),
		ActiveCount:     len(r.active),
		EstimatedWaitS:  r.estimateWaitLocked(pos),
		PollIntervalSec: r.cfg.QueuePollIntervalSec,
		Forged:          forged,
		Reason:          "enqueued",
	}
}

// Poll checks queue position for /__fbi_wr/status without renewing active sessions.
func (r *Room) Poll(ua, cookieVal string) Result {
	r.mu.Lock()
	defer r.mu.Unlock()

	now := r.nowFn()
	r.sweepLocked(now)
	r.promoteLocked(now)

	if !r.cfg.Enabled {
		return Result{Decision: DecisionAdmitted, Reason: "disabled", PollIntervalSec: r.cfg.QueuePollIntervalSec}
	}

	uaHash := shortHash(ua)
	sid, ok := r.verifyCookieLocked(cookieVal, uaHash)
	if !ok {
		r.forgedTotal++
		return Result{Decision: DecisionQueued, Forged: true, QueueLen: len(r.queue), ActiveCount: len(r.active), PollIntervalSec: r.cfg.QueuePollIntervalSec, Reason: "invalid_cookie"}
	}
	sess, exists := r.sessions[sid]
	if !exists {
		return Result{Decision: DecisionTimedOut, QueueLen: len(r.queue), ActiveCount: len(r.active), PollIntervalSec: r.cfg.QueuePollIntervalSec, Reason: "session_expired"}
	}
	if sess.state == stateAdmitted {
		// Note: Poll does NOT renew lastActive (17C.2.5: prevent idle keep-alive via polling).
		return Result{
			Decision:        DecisionAdmitted,
			SessionID:       sess.id,
			ActiveCount:     len(r.active),
			QueueLen:        len(r.queue),
			PollIntervalSec: r.cfg.QueuePollIntervalSec,
			Reason:          "promoted",
		}
	}
	if now.Sub(sess.enqueuedAt) > time.Duration(r.cfg.MaxWaitSec)*time.Second {
		r.removeQueuedLocked(sess.id)
		r.timeoutTotal++
		return Result{
			Decision:        DecisionTimedOut,
			SessionID:       sess.id,
			ActiveCount:     len(r.active),
			QueueLen:        len(r.queue),
			PollIntervalSec: r.cfg.QueuePollIntervalSec,
			Reason:          "max_wait_exceeded",
		}
	}
	sess.lastPoll = now
	pos := r.positionLocked(sess.id)
	return Result{
		Decision:        DecisionQueued,
		SessionID:       sess.id,
		Ticket:          sess.ticket,
		Position:        pos,
		QueueLen:        len(r.queue),
		ActiveCount:     len(r.active),
		EstimatedWaitS:  r.estimateWaitLocked(pos),
		PollIntervalSec: r.cfg.QueuePollIntervalSec,
		Reason:          "waiting",
	}
}

// Drain immediately admits all currently queued visitors and clears the queue (17C.2.7).
func (r *Room) Drain() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.drainLocked(r.nowFn())
}

func (r *Room) drainLocked(now time.Time) int {
	n := len(r.queue)
	if n == 0 {
		return 0
	}
	for _, sess := range r.queue {
		sess.state = stateAdmitted
		sess.admittedAt = now
		sess.lastActive = now
		r.active[sess.id] = sess
		r.admittedTotal++
	}
	r.queue = nil
	r.drainedTotal += int64(n)
	if len(r.active) > r.peakActive {
		r.peakActive = len(r.active)
	}
	return n
}

// Stats returns a snapshot of waiting room metrics.
func (r *Room) Stats() Stats {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.nowFn()
	r.sweepLocked(now)
	r.promoteLocked(now)
	avg := int64(0)
	if r.waitSamples > 0 {
		avg = r.waitSumSec / r.waitSamples
	}
	return Stats{
		SiteID:         r.siteID,
		Enabled:        r.cfg.Enabled,
		ObserveOnly:    r.cfg.ObserveOnly,
		ActiveCount:    len(r.active),
		MaxActive:      r.cfg.MaxActiveSessions,
		QueuedCount:    len(r.queue),
		MaxQueueSize:   r.cfg.MaxQueueSize,
		PeakActive:     r.peakActive,
		AdmittedTotal:  r.admittedTotal,
		QueuedTotal:    r.queuedTotal,
		TimeoutTotal:   r.timeoutTotal,
		RejectedTotal:  r.rejectedTotal,
		BypassTotal:    r.bypassTotal,
		ForgedTotal:    r.forgedTotal,
		DrainedTotal:   r.drainedTotal,
		AverageWaitSec: avg,
	}
}

func (r *Room) isExemptLocked(path string, ip netip.Addr) bool {
	// Built-in exemptions (17C.2.2 & 17C.2.5)
	if strings.HasPrefix(path, "/__fbi_wr/") || strings.HasPrefix(path, "/.fbiwaf/") || path == "/healthz" {
		return true
	}
	for _, m := range r.exemptPaths {
		if m.match(path) {
			return true
		}
	}
	if ip.IsValid() {
		u := ip.Unmap()
		for _, p := range r.exemptNets {
			if p.Contains(u) {
				return true
			}
		}
	}
	if len(r.scopeMatchers) > 0 {
		matched := false
		for _, m := range r.scopeMatchers {
			if m.match(path) {
				matched = true
				break
			}
		}
		if !matched {
			return true
		}
	}
	return false
}

func (r *Room) sweepLocked(now time.Time) {
	activeTTL := time.Duration(r.cfg.ActiveTimeoutSec) * time.Second
	for id, sess := range r.active {
		if now.Sub(sess.lastActive) >= activeTTL {
			delete(r.active, id)
			delete(r.sessions, id)
		}
	}
	maxWait := time.Duration(r.cfg.MaxWaitSec) * time.Second
	kept := r.queue[:0]
	for _, sess := range r.queue {
		if now.Sub(sess.enqueuedAt) > maxWait {
			delete(r.sessions, sess.id)
			r.timeoutTotal++
			continue
		}
		kept = append(kept, sess)
	}
	r.queue = kept
}

func (r *Room) canAdmitImmediatelyLocked(now time.Time) bool {
	if len(r.queue) > 0 {
		return false
	}
	if len(r.active) >= r.cfg.MaxActiveSessions {
		return false
	}
	if r.cfg.AdmitRatePerSec > 0 {
		r.refillTokensLocked(now)
		if r.admitTokens < 1 {
			return false
		}
		r.admitTokens -= 1
	}
	return true
}

func (r *Room) refillTokensLocked(now time.Time) {
	if r.cfg.AdmitRatePerSec <= 0 {
		return
	}
	elapsed := now.Sub(r.lastAdmitAt).Seconds()
	if elapsed > 0 {
		r.admitTokens += elapsed * float64(r.cfg.AdmitRatePerSec)
		capTokens := float64(r.cfg.AdmitRatePerSec)
		if r.admitTokens > capTokens {
			r.admitTokens = capTokens
		}
		r.lastAdmitAt = now
	}
}

func (r *Room) promoteLocked(now time.Time) {
	if len(r.queue) == 0 {
		return
	}
	if r.cfg.AdmitRatePerSec > 0 {
		r.refillTokensLocked(now)
	}
	for len(r.queue) > 0 && len(r.active) < r.cfg.MaxActiveSessions {
		if r.cfg.AdmitRatePerSec > 0 {
			if r.admitTokens < 1 {
				break
			}
			r.admitTokens -= 1
		}
		head := r.queue[0]
		r.queue = r.queue[1:]
		r.enforcePerIPCapLocked(head.ipKey)
		head.state = stateAdmitted
		head.admittedAt = now
		head.lastActive = now
		r.active[head.id] = head
		r.admittedTotal++
		waitSec := int64(now.Sub(head.enqueuedAt).Seconds())
		if waitSec < 0 {
			waitSec = 0
		}
		r.waitSumSec += waitSec
		r.waitSamples++
		if len(r.active) > r.peakActive {
			r.peakActive = len(r.active)
		}
	}
}

// enforcePerIPCapLocked evicts the least-recently-active session for the same IP
// when per_ip_max_sessions is reached (17C.2.5: prevent single-IP multi-tab hoarding).
func (r *Room) enforcePerIPCapLocked(ipKey string) {
	capPerIP := r.cfg.PerIPMaxSessions
	if capPerIP <= 0 || ipKey == "" {
		return
	}
	var same []*session
	for _, s := range r.active {
		if s.ipKey == ipKey {
			same = append(same, s)
		}
	}
	if len(same) < capPerIP {
		return
	}
	sort.Slice(same, func(i, j int) bool {
		return same[i].lastActive.Before(same[j].lastActive)
	})
	for i := 0; i <= len(same)-capPerIP; i++ {
		delete(r.active, same[i].id)
		delete(r.sessions, same[i].id)
	}
}

func (r *Room) removeQueuedLocked(id string) {
	for i, s := range r.queue {
		if s.id == id {
			r.queue = append(r.queue[:i], r.queue[i+1:]...)
			break
		}
	}
	delete(r.sessions, id)
}

func (r *Room) positionLocked(id string) int {
	for i, s := range r.queue {
		if s.id == id {
			return i + 1
		}
	}
	return 0
}

func (r *Room) estimateWaitLocked(pos int) int {
	if pos <= 0 {
		return 0
	}
	if r.cfg.AdmitRatePerSec > 0 {
		sec := pos / r.cfg.AdmitRatePerSec
		if sec < 1 {
			sec = 1
		}
		return sec
	}
	// Estimate based on active turnover (active_timeout / max_active).
	perSlot := float64(r.cfg.ActiveTimeoutSec) / float64(maxInt(r.cfg.MaxActiveSessions, 1))
	est := int(perSlot*float64(pos)) + 1
	if est > r.cfg.MaxWaitSec {
		est = r.cfg.MaxWaitSec
	}
	return est
}

func (r *Room) signCookieLocked(sid, uaHash string) string {
	bind := ""
	if r.cfg.BindUA {
		bind = uaHash
	}
	mac := hmac.New(sha256.New, r.secret)
	fmt.Fprintf(mac, "fbi-wr-v1|%s|%s|%s", r.siteID, sid, bind)
	sig := hex.EncodeToString(mac.Sum(nil))[:32]
	return sid + "." + sig
}

func (r *Room) verifyCookieLocked(val, uaHash string) (string, bool) {
	parts := strings.Split(val, ".")
	if len(parts) != 2 || len(parts[0]) < 16 || len(parts[1]) != 32 {
		return "", false
	}
	want := r.signCookieLocked(parts[0], uaHash)
	if !hmac.Equal([]byte(want), []byte(val)) {
		return "", false
	}
	return parts[0], true
}

func newSessionID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
}

func ipKeyOf(ip netip.Addr) string {
	if !ip.IsValid() {
		return ""
	}
	u := ip.Unmap()
	if u.Is6() {
		return netip.PrefixFrom(u, 64).Masked().String()
	}
	return u.String()
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// WriteQueueResponse renders the self-contained waiting room page (or JSON 429 for API/XHR).
func WriteQueueResponse(w http.ResponseWriter, req *http.Request, res Result, cookieName string) {
	if res.SignedCookie != "" && cookieName != "" {
		http.SetCookie(w, &http.Cookie{
			Name:     cookieName,
			Value:    res.SignedCookie,
			Path:     "/",
			HttpOnly: true,
			Secure:   req.TLS != nil,
			SameSite: http.SameSiteLaxMode,
		})
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("X-Queue-Position", strconv.Itoa(res.Position))

	if res.Decision == DecisionRejectedFull {
		w.Header().Set("Retry-After", "30")
		if wantsJSON(req) {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code":        503,
				"status":      "queue_full",
				"message":     "当前访问人数已达排队上限，请稍后重试",
				"retry_after": 30,
			})
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = fmt.Fprint(w, queueFullHTML)
		return
	}

	if res.Decision == DecisionTimedOut {
		w.Header().Set("Retry-After", "15")
		if wantsJSON(req) {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code":        503,
				"status":      "timed_out",
				"message":     "排队等待超时，请刷新页面重新排队",
				"retry_after": 15,
			})
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = fmt.Fprint(w, queueTimeoutHTML)
		return
	}

	// DecisionQueued
	if wantsJSON(req) {
		w.Header().Set("Retry-After", strconv.Itoa(maxInt(res.PollIntervalSec, 1)))
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusTooManyRequests)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code":               429,
			"status":             "queued",
			"position":           res.Position,
			"queue_len":          res.QueueLen,
			"estimated_wait_sec": res.EstimatedWaitS,
			"poll_interval_sec":  res.PollIntervalSec,
			"status_url":         StatusPath,
		})
		return
	}

	// Safe relative return URL (prevent open redirect).
	returnURL := req.URL.RequestURI()
	if !strings.HasPrefix(returnURL, "/") || strings.HasPrefix(returnURL, "//") {
		returnURL = "/"
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, queuePageHTML,
		res.Position,
		res.EstimatedWaitS,
		maxInt(res.PollIntervalSec, 1),
		html.EscapeString(StatusPath),
		html.EscapeString(url.QueryEscape(returnURL)),
		strconv.Quote(returnURL),
	)
}

// WritePollResponse renders the JSON response for GET /__fbi_wr/status.
func WritePollResponse(w http.ResponseWriter, res Result) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":             strings.ToLower(string(res.Decision)),
		"admitted":           res.Decision == DecisionAdmitted,
		"position":           res.Position,
		"queue_len":          res.QueueLen,
		"estimated_wait_sec": res.EstimatedWaitS,
		"poll_interval_sec":  res.PollIntervalSec,
	})
}

func wantsJSON(req *http.Request) bool {
	accept := strings.ToLower(req.Header.Get("Accept"))
	if strings.Contains(accept, "application/json") && !strings.Contains(accept, "text/html") {
		return true
	}
	if strings.EqualFold(req.Header.Get("X-Requested-With"), "XMLHttpRequest") {
		return true
	}
	return false
}

const queuePageHTML = `<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light dark"><meta name="robots" content="noindex, nofollow"><title>智能排队等候室 · FBI-WAF</title>
<style>
:root{color-scheme:light dark;--accent:#00b578;--bg:#f4f6f9;--card:#fff;--ink:#1d2129;--ink2:#4e5969;--muted:#86909c;--line:#e5e6eb;--soft:#f7f8fa;--ok-soft:#e6f8f1}
*{box-sizing:border-box}
body{margin:0;min-height:100dvh;background:radial-gradient(ellipse 80%% 45%% at 50%% -10%%,rgba(0,181,120,.12),transparent 70%%),var(--bg);color:var(--ink);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;display:flex;align-items:center;justify-content:center;padding:24px 16px}
.wrap{width:min(100%%,540px);display:flex;flex-direction:column;gap:14px}
.card{background:var(--card);border:1px solid var(--line);border-radius:16px;box-shadow:0 12px 36px rgba(15,23,42,.06);overflow:hidden}
.card:before{content:"";display:block;height:4px;background:linear-gradient(90deg,#087f68,#00b578)}
.head{display:flex;align-items:center;justify-content:space-between;padding:14px 22px;border-bottom:1px solid var(--line);font-size:14px;font-weight:700}
.pill{display:inline-flex;align-items:center;gap:6px;padding:3px 10px;border-radius:999px;background:var(--ok-soft);color:var(--accent);font-size:11.5px;font-weight:600}
.dot{width:6px;height:6px;border-radius:50%%;background:currentColor}
.body{padding:32px 28px 28px;text-align:center}
.emblem{width:76px;height:76px;border-radius:50%%;margin:0 auto 18px;display:grid;place-items:center;background:var(--ok-soft);color:var(--accent)}
h1{font-size:22px;margin:0 0 8px;letter-spacing:-.02em}
.meta{font-size:13.5px;color:var(--ink2);margin:0 0 18px}
.metrics{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px;margin:18px 0}
.tile{padding:14px;border-radius:10px;background:var(--soft);border:1px solid var(--line)}
.tile span{display:block;font-size:12px;color:var(--muted)}
.num{display:block;margin-top:4px;font-size:28px;font-weight:800;color:var(--accent);font-variant-numeric:tabular-nums}
.foot{text-align:center;font-size:12px;color:var(--muted)}
@media(prefers-color-scheme:dark){:root{--bg:#0b111e;--card:#131b2c;--ink:#f1f5f9;--ink2:#cbd5e1;--muted:#8b9bb4;--line:#24314a;--soft:#182236;--ok-soft:rgba(11,193,140,.16);--accent:#0bc18c}}
</style></head>
<body><div class="wrap"><main class="card">
<header class="head"><span>FBI-WAF</span><span class="pill"><span class="dot"></span>排队削峰保护</span></header>
<div class="body">
<div class="emblem" aria-hidden="true"><svg width="36" height="36" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg></div>
<h1>当前访问人数较多，正在为您排队</h1>
<p class="meta">请保持此页面开启，轮到您时将自动无感跳转至业务站点。</p>
<div class="metrics">
  <div class="tile"><span>当前排队位次</span><strong class="num" id="pos">%d</strong></div>
  <div class="tile"><span>预计等待（秒）</span><strong class="num" id="eta">%d</strong></div>
</div>
<noscript><p class="meta">未启用 JavaScript，请稍后手动刷新本页面。</p></noscript>
<script>
(function(){
  var interval = %d * 1000, statusUrl = "%s?next=%s", target = %s;
  function poll(){
    fetch(statusUrl, {credentials:"same-origin", cache:"no-store"})
      .then(function(r){ return r.json(); })
      .then(function(d){
        if (d.admitted) { location.replace(target); return; }
        if (d.status === "timed_out") { location.reload(); return; }
        if (typeof d.position === "number") document.getElementById("pos").textContent = String(d.position);
        if (typeof d.estimated_wait_sec === "number") document.getElementById("eta").textContent = String(d.estimated_wait_sec);
        interval = Math.min(interval * 1.2, 30000);
        setTimeout(poll, interval);
      })
      .catch(function(){ interval = Math.min(interval * 1.5, 30000); setTimeout(poll, interval); });
  }
  setTimeout(poll, interval);
})();
</script></div></main><footer class="foot">Protected by FBI-WAF · 智能排队等候室</footer></div></body></html>`

const queueFullHTML = `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light dark"><title>当前排队已满 · FBI-WAF</title><style>:root{color-scheme:light dark;--bg:#f4f6f9;--card:#fff;--ink:#1d2129;--muted:#4e5969;--line:#e5e6eb;--warn:#ff7d00;--warn-soft:#fff7e8;--accent:#00b578}*{box-sizing:border-box}body{margin:0;min-height:100dvh;background:var(--bg);color:var(--ink);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;display:flex;align-items:center;justify-content:center;padding:24px 16px}.card{width:min(100%,520px);background:var(--card);border:1px solid var(--line);border-radius:16px;box-shadow:0 12px 36px rgba(15,23,42,.06);overflow:hidden;text-align:center}.card:before{content:"";display:block;height:4px;background:var(--warn)}.body{padding:36px 28px}.badge{display:inline-block;padding:4px 12px;border-radius:999px;background:var(--warn-soft);color:var(--warn);font-size:12px;font-weight:700;margin-bottom:14px}h1{font-size:22px;margin:0 0 10px}p{font-size:14px;color:var(--muted);margin:0 0 22px}a{display:inline-flex;align-items:center;justify-content:center;min-height:40px;padding:0 22px;border-radius:8px;background:var(--accent);color:#fff;text-decoration:none;font-weight:600;font-size:13.5px}@media(prefers-color-scheme:dark){:root{--bg:#0b111e;--card:#131b2c;--ink:#f1f5f9;--muted:#cbd5e1;--line:#24314a;--warn-soft:rgba(245,158,11,.16);--accent:#0bc18c}}</style></head><body><main class="card"><div class="body"><span class="badge">HTTP 503 · QUEUE FULL</span><h1>当前排队人数已达上限</h1><p>站点正在承载高峰访问流量，请等待 30 秒后刷新重新进入队列。</p><a href="/">返回首页</a></div></main></body></html>`

const queueTimeoutHTML = `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light dark"><title>排队等待已超时 · FBI-WAF</title><style>:root{color-scheme:light dark;--bg:#f4f6f9;--card:#fff;--ink:#1d2129;--muted:#4e5969;--line:#e5e6eb;--warn:#ff7d00;--warn-soft:#fff7e8;--accent:#00b578}*{box-sizing:border-box}body{margin:0;min-height:100dvh;background:var(--bg);color:var(--ink);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;display:flex;align-items:center;justify-content:center;padding:24px 16px}.card{width:min(100%,520px);background:var(--card);border:1px solid var(--line);border-radius:16px;box-shadow:0 12px 36px rgba(15,23,42,.06);overflow:hidden;text-align:center}.card:before{content:"";display:block;height:4px;background:var(--warn)}.body{padding:36px 28px}.badge{display:inline-block;padding:4px 12px;border-radius:999px;background:var(--warn-soft);color:var(--warn);font-size:12px;font-weight:700;margin-bottom:14px}h1{font-size:22px;margin:0 0 10px}p{font-size:14px;color:var(--muted);margin:0 0 22px}a{display:inline-flex;align-items:center;justify-content:center;min-height:40px;padding:0 22px;border-radius:8px;background:var(--accent);color:#fff;text-decoration:none;font-weight:600;font-size:13.5px}@media(prefers-color-scheme:dark){:root{--bg:#0b111e;--card:#131b2c;--ink:#f1f5f9;--muted:#cbd5e1;--line:#24314a;--warn-soft:rgba(245,158,11,.16);--accent:#0bc18c}}</style></head><body><main class="card"><div class="body"><span class="badge">HTTP 503 · QUEUE TIMEOUT</span><h1>排队等待已超时</h1><p>您的排队凭证已超过最长等待时限，请点击下方按钮重新进入排队。</p><a href="/">重新进入排队</a></div></main></body></html>`
