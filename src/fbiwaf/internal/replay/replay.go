package replay

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"fbiwaf/internal/config"
)

// HeaderName is the HTTP header used to deliver and submit anti-replay nonces (17C.4.2).
const HeaderName = "X-FBI-Nonce"

// FormFieldName is the hidden form field name used in form_only/auto mode.
const FormFieldName = "_fbi_nonce"

// Verdict classifies the outcome of replay verification.
type Verdict string

const (
	VerdictBypass        Verdict = "BYPASS"         // disabled, method/path exempt
	VerdictValid         Verdict = "VALID"          // fresh valid nonce atomically consumed
	VerdictGraceAllowed  Verdict = "GRACE_ALLOWED"  // first duplicate within grace_window_ms (double-click tolerance)
	VerdictReplaySuspect Verdict = "REPLAY_SUSPECT" // replayed, expired, or binding mismatch
	VerdictMissing       Verdict = "MISSING"        // no nonce supplied on protected endpoint
)

// Result holds the verification result and recommended action.
type Result struct {
	Verdict Verdict `json:"verdict"`
	Action  string  `json:"action"` // allow | observe | challenge
	Reason  string  `json:"reason,omitempty"`
}

// Stats exposes runtime counters for observability.
type Stats struct {
	Enabled        bool  `json:"enabled"`
	ActiveNonces   int   `json:"active_nonces"`
	IssuedTotal    int64 `json:"issued_total"`
	ValidTotal     int64 `json:"valid_total"`
	GraceTotal     int64 `json:"grace_total"`
	ReplayTotal    int64 `json:"replay_total"`
	MissingTotal   int64 `json:"missing_total"`
	EvictedTotal   int64 `json:"evicted_total"`
}

type nonceRecord struct {
	binding    string
	expiresAt  time.Time
	consumedAt time.Time
	graceUsed  bool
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
	return path == m.raw
}

// Guard enforces 17C.4 one-time request anti-replay protection for one site.
// Only SHA-256 hashes of nonces are stored in memory; raw nonces are never persisted or logged.
type Guard struct {
	mu          sync.Mutex
	siteID      string
	cfg         config.ReplayProtectionConfig
	nowFn       func() time.Time
	methods     map[string]bool
	scopePaths  []pathMatcher
	exemptPaths []pathMatcher

	// Keyed by hex(sha256(rawNonce)) — never stores raw nonce.
	store        map[string]*nonceRecord
	issuedTotal  int64
	validTotal   int64
	graceTotal   int64
	replayTotal  int64
	missingTotal int64
	evictedTotal int64
	lastGC       time.Time
}

// New constructs a replay guard for one site.
func New(siteID string, cfg config.ReplayProtectionConfig) *Guard {
	g := &Guard{
		siteID: siteID,
		nowFn:  time.Now,
		store:  map[string]*nonceRecord{},
		lastGC: time.Now(),
	}
	g.UpdateConfig(cfg)
	return g
}

// SetClock overrides the clock for deterministic tests.
func (g *Guard) SetClock(fn func() time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if fn != nil {
		g.nowFn = fn
	} else {
		g.nowFn = time.Now
	}
}

// UpdateConfig hot-reloads guard settings while preserving outstanding nonces.
func (g *Guard) UpdateConfig(cfg config.ReplayProtectionConfig) {
	eff := config.EffectiveReplayProtection(&cfg)
	// Preserve explicit 0 grace window if user set enabled=true and GraceWindowMs==0;
	// default to 2000ms only when negative or uninitialized.
	if cfg.GraceWindowMs < 0 {
		eff.GraceWindowMs = 2000
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.cfg = eff
	g.methods = map[string]bool{}
	for _, m := range eff.Methods {
		g.methods[strings.ToUpper(strings.TrimSpace(m))] = true
	}
	g.scopePaths = compileMatchers(eff.ScopePaths)
	g.exemptPaths = compileMatchers(eff.ExemptPaths)
}

// Enabled reports whether anti-replay protection is enabled.
func (g *Guard) Enabled() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.cfg.Enabled
}

// InjectMode returns the configured injection mode (auto / header_only / form_only).
func (g *Guard) InjectMode() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.cfg.InjectMode
}

// Issue mints a single-use nonce bound to session/client fingerprint, returning the raw nonce for delivery.
func (g *Guard) Issue(binding string) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.cfg.Enabled {
		return ""
	}
	now := g.nowFn()
	if now.Sub(g.lastGC) > time.Minute {
		g.gcLocked(now)
		g.lastGC = now
	}
	if len(g.store) >= g.cfg.MaxEntries {
		// Evict expired first, then fail-open by evicting oldest to stay bounded.
		g.gcLocked(now)
		if len(g.store) >= g.cfg.MaxEntries {
			g.evictOneOldestLocked()
		}
	}
	var rawBytes [16]byte
	_, _ = rand.Read(rawBytes[:])
	raw := hex.EncodeToString(rawBytes[:])
	digest := hashNonce(raw)
	g.store[digest] = &nonceRecord{
		binding:   binding,
		expiresAt: now.Add(time.Duration(g.cfg.NonceTTLSec) * time.Second),
	}
	g.issuedTotal++
	return raw
}

// Verify checks an incoming request against the anti-replay store.
func (g *Guard) Verify(method, path, binding, rawNonce string) Result {
	g.mu.Lock()
	defer g.mu.Unlock()

	if !g.cfg.Enabled || !g.isProtectedLocked(method, path) {
		return Result{Verdict: VerdictBypass, Action: "allow", Reason: "exempt"}
	}

	now := g.nowFn()
	if now.Sub(g.lastGC) > time.Minute {
		g.gcLocked(now)
		g.lastGC = now
	}

	rawNonce = strings.TrimSpace(rawNonce)
	if rawNonce == "" {
		g.missingTotal++
		return Result{
			Verdict: VerdictMissing,
			Action:  g.cfg.CompatMode,
			Reason:  "missing_nonce",
		}
	}

	digest := hashNonce(rawNonce)
	rec, ok := g.store[digest]
	if !ok {
		g.replayTotal++
		return Result{
			Verdict: VerdictReplaySuspect,
			Action:  "challenge",
			Reason:  "unknown_or_expired_nonce",
		}
	}
	if now.After(rec.expiresAt) {
		delete(g.store, digest)
		g.replayTotal++
		return Result{
			Verdict: VerdictReplaySuspect,
			Action:  "challenge",
			Reason:  "nonce_expired",
		}
	}
	if rec.binding != "" && binding != "" && rec.binding != binding {
		g.replayTotal++
		return Result{
			Verdict: VerdictReplaySuspect,
			Action:  "challenge",
			Reason:  "binding_mismatch",
		}
	}

	// First consumption.
	if rec.consumedAt.IsZero() {
		rec.consumedAt = now
		g.validTotal++
		if g.cfg.GraceWindowMs <= 0 {
			delete(g.store, digest)
		}
		return Result{Verdict: VerdictValid, Action: "allow", Reason: "nonce_consumed"}
	}

	// Duplicate submission: allow one retry inside grace_window_ms (17C.4.3 double-click protection).
	grace := time.Duration(g.cfg.GraceWindowMs) * time.Millisecond
	if !rec.graceUsed && grace > 0 && now.Sub(rec.consumedAt) <= grace {
		rec.graceUsed = true
		g.graceTotal++
		return Result{Verdict: VerdictGraceAllowed, Action: "allow", Reason: "grace_window_retry"}
	}

	g.replayTotal++
	return Result{
		Verdict: VerdictReplaySuspect,
		Action:  "challenge",
		Reason:  "nonce_replayed",
	}
}

// ShouldSkipResponseInjection checks 17C.4.3 rules: never inject into cached responses or static assets.
func ShouldSkipResponseInjection(req *http.Request, respHeader http.Header) bool {
	cc := strings.ToLower(respHeader.Get("Cache-Control"))
	if strings.Contains(cc, "public") || strings.Contains(cc, "max-age=") || strings.Contains(cc, "s-maxage=") {
		if !strings.Contains(cc, "no-store") && !strings.Contains(cc, "no-cache") && !strings.Contains(cc, "max-age=0") {
			return true
		}
	}
	p := strings.ToLower(req.URL.Path)
	for _, ext := range []string{".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".map"} {
		if strings.HasSuffix(p, ext) {
			return true
		}
	}
	return false
}

// InjectHTML adds hidden _fbi_nonce inputs to HTML forms (and lightweight fetch/XHR header helper in auto mode).
func InjectHTML(body []byte, nonce, injectMode string) ([]byte, bool) {
	if nonce == "" || injectMode == "header_only" || len(body) == 0 {
		return body, false
	}
	lower := bytes.ToLower(body)
	changed := false
	out := body

	// Form hidden field injection (works even without JS).
	if bytes.Contains(lower, []byte("</form>")) {
		hidden := []byte(fmt.Sprintf(`<input type="hidden" name="%s" value="%s"></form>`, FormFieldName, nonce))
		reFormClose := regexp.MustCompile(`(?i)</form>`)
		out = reFormClose.ReplaceAll(out, hidden)
		changed = true
	}

	if injectMode == "auto" {
		snippet := []byte(fmt.Sprintf(
			`<meta name="fbi-nonce" content="%s"><script>(function(){var n="%s";var f=window.fetch;if(f){window.fetch=function(u,o){o=o||{};var m=(o.method||"GET").toUpperCase();if(m!=="GET"&&m!=="HEAD"){o.headers=new Headers(o.headers||{});if(!o.headers.has("%s"))o.headers.set("%s",n);}return f.call(this,u,o);};}})();</script>`,
			nonce, nonce, HeaderName, HeaderName,
		))
		idx := bytes.Index(bytes.ToLower(out), []byte("</head>"))
		if idx < 0 {
			idx = bytes.Index(bytes.ToLower(out), []byte("</body>"))
		}
		if idx >= 0 {
			buf := make([]byte, 0, len(out)+len(snippet))
			buf = append(buf, out[:idx]...)
			buf = append(buf, snippet...)
			buf = append(buf, out[idx:]...)
			out = buf
			changed = true
		}
	}
	return out, changed
}

// Stats returns a snapshot of anti-replay metrics.
func (g *Guard) Stats() Stats {
	g.mu.Lock()
	defer g.mu.Unlock()
	return Stats{
		Enabled:      g.cfg.Enabled,
		ActiveNonces: len(g.store),
		IssuedTotal:  g.issuedTotal,
		ValidTotal:   g.validTotal,
		GraceTotal:   g.graceTotal,
		ReplayTotal:  g.replayTotal,
		MissingTotal: g.missingTotal,
		EvictedTotal: g.evictedTotal,
	}
}

func (g *Guard) isProtectedLocked(method, path string) bool {
	if strings.HasPrefix(path, "/__fbi_wr/") || strings.HasPrefix(path, "/.fbiwaf/") || path == "/healthz" {
		return false
	}
	if !g.methods[strings.ToUpper(method)] {
		return false
	}
	for _, m := range g.exemptPaths {
		if m.match(path) {
			return false
		}
	}
	if len(g.scopePaths) > 0 {
		for _, m := range g.scopePaths {
			if m.match(path) {
				return true
			}
		}
		return false
	}
	return true
}

func (g *Guard) gcLocked(now time.Time) {
	grace := time.Duration(g.cfg.GraceWindowMs) * time.Millisecond
	for k, rec := range g.store {
		if now.After(rec.expiresAt) {
			delete(g.store, k)
			continue
		}
		if !rec.consumedAt.IsZero() && now.Sub(rec.consumedAt) > grace+time.Minute {
			delete(g.store, k)
		}
	}
}

func (g *Guard) evictOneOldestLocked() {
	var oldestKey string
	var oldestExp time.Time
	for k, rec := range g.store {
		if oldestKey == "" || rec.expiresAt.Before(oldestExp) {
			oldestKey = k
			oldestExp = rec.expiresAt
		}
	}
	if oldestKey != "" {
		delete(g.store, oldestKey)
		g.evictedTotal++
	}
}

func hashNonce(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}
