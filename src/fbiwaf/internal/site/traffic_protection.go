package site

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"fbiwaf/internal/cc"
	"fbiwaf/internal/config"
	"fbiwaf/internal/replay"
	"fbiwaf/internal/tx"
	"fbiwaf/internal/waitingroom"
)

// serveWaitingRoomStatus serves GET /__fbi_wr/status (17C.2.4).
// This endpoint is strictly exempt from waiting room, CC rate limiting, and rule checks.
func (r *Runtime) serveWaitingRoomStatus(w http.ResponseWriter, req *http.Request, s *Site) {
	if req.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if s == nil || s.wr == nil || !s.wr.Enabled() {
		waitingroom.WritePollResponse(w, waitingroom.Result{Decision: waitingroom.DecisionAdmitted, Reason: "disabled"})
		return
	}
	cookieVal := cookieValue(req, s.wr.CookieName())
	res := s.wr.Poll(req.UserAgent(), cookieVal)
	waitingroom.WritePollResponse(w, res)
}

// evaluateWaitingRoom runs AFTER final verdict allows/observes the request and
// BEFORE forwarding to upstream (17C.2.4). Returns true if the response was already written.
func (r *Runtime) evaluateWaitingRoom(w http.ResponseWriter, req *http.Request, s *Site, t *tx.Transaction, finish func(int, string)) bool {
	if s == nil || s.wr == nil || !s.wr.Enabled() || s.Cfg.RunMode == "mirror" {
		return false
	}
	cookieName := s.wr.CookieName()
	cookieVal := cookieValue(req, cookieName)
	res := s.wr.Evaluate(req.URL.Path, t.RemoteIP, req.UserAgent(), cookieVal)

	if res.Forged {
		t.SetTX("waiting_room_forged", "1")
	}
	t.SetTX("waiting_room_decision", string(res.Decision))

	switch res.Decision {
	case waitingroom.DecisionBypass, waitingroom.DecisionObserve:
		return false
	case waitingroom.DecisionAdmitted:
		// Set signed cookie when newly granted or rotated.
		if res.SignedCookie != "" && res.SignedCookie != cookieVal {
			http.SetCookie(w, &http.Cookie{
				Name:     cookieName,
				Value:    res.SignedCookie,
				Path:     "/",
				HttpOnly: true,
				Secure:   req.TLS != nil,
				SameSite: http.SameSiteLaxMode,
			})
		}
		return false
	case waitingroom.DecisionQueued:
		waitingroom.WriteQueueResponse(w, req, res, cookieName)
		status := http.StatusOK
		if strings.Contains(strings.ToLower(req.Header.Get("Accept")), "application/json") || strings.EqualFold(req.Header.Get("X-Requested-With"), "XMLHttpRequest") {
			status = http.StatusTooManyRequests
		}
		t.Msg = "waiting_room: queued at position " + strconv.Itoa(res.Position)
		finish(status, "waiting_room")
		return true
	case waitingroom.DecisionTimedOut:
		waitingroom.WriteQueueResponse(w, req, res, cookieName)
		t.Msg = "waiting_room: max_wait_exceeded"
		finish(http.StatusServiceUnavailable, "waiting_room")
		return true
	case waitingroom.DecisionRejectedFull:
		waitingroom.WriteQueueResponse(w, req, res, cookieName)
		t.Msg = "waiting_room: queue_full"
		finish(http.StatusServiceUnavailable, "waiting_room")
		return true
	default:
		return false
	}
}

// evaluateRateLimit evaluates 17C.3 site + global frequency-limit rules (single pass, strictest action wins).
func (r *Runtime) evaluateRateLimit(req *http.Request, s *Site, t *tx.Transaction) cc.RateDecision {
	if s == nil {
		return cc.RateDecision{Action: cc.RateActionAllow}
	}
	// Never count built-in waiting room / challenge endpoints (17C.2.6).
	if strings.HasPrefix(req.URL.Path, "/__fbi_wr/") || strings.HasPrefix(req.URL.Path, "/.fbiwaf/") {
		return cc.RateDecision{Action: cc.RateActionAllow}
	}

	humanValid := false
	mgr := s.ccm
	if mgr == nil {
		mgr = r.ccm
	}
	if mgr != nil {
		tok := cookieValue(req, "fbiwaf_cc")
		if tok != "" && mgr.ValidClearance(t.RemoteIP, req.UserAgent(), ccScope(s, req.Host), tok) {
			humanValid = true
		}
	}

	rr := cc.RateRequest{
		SiteID:          s.Cfg.ID,
		IP:              t.RemoteIP,
		Path:            req.URL.Path,
		SessionID:       cookieValue(req, "fbi_sid"),
		HumanTokenValid: humanValid,
		Whitelisted:     t.GetTX("whitelisted") == "1",
	}

	best := cc.RateDecision{Action: cc.RateActionAllow}
	if s.rl != nil && s.rl.Enabled() {
		best = s.rl.Evaluate(rr)
	}
	var grl *cc.RateLimiter
	if snap := r.snap.Load(); snap != nil {
		grl = snap.globalRL
	}
	if grl != nil && grl.Enabled() {
		gd := grl.Evaluate(rr)
		if rateActionRank(gd.Action) > rateActionRank(best.Action) {
			best = gd
		}
	}
	if best.Action != cc.RateActionAllow {
		t.SetTX("rate_limit_rule", best.RuleName)
		t.SetTX("rate_limit_action", string(best.Action))
		t.SetTX("rate_limit_detail", best.Detail)
	}
	return best
}

func rateActionRank(a cc.RateAction) int {
	switch a {
	case cc.RateActionThrottle:
		return 5
	case cc.RateActionBan:
		return 4
	case cc.RateActionBlock:
		return 3
	case cc.RateActionChallenge:
		return 2
	case cc.RateActionObserve:
		return 1
	default:
		return 0
	}
}

// applyRateLimitAction enforces a 17C.3 decision in the legacy gateway path.
// Returns true if the request has been handled (blocked/challenged).
func (r *Runtime) applyRateLimitAction(w http.ResponseWriter, req *http.Request, s *Site, t *tx.Transaction, d cc.RateDecision, enforce bool, finish func(int, string)) bool {
	if d.Action == cc.RateActionAllow || d.Action == cc.RateActionObserve || !enforce {
		return false
	}
	t.Msg = d.Detail
	switch d.Action {
	case cc.RateActionChallenge:
		r.serveChallengePage(w, req, t)
		finish(http.StatusTooManyRequests, "challenge")
		return true
	case cc.RateActionBan, cc.RateActionThrottle:
		finish(http.StatusTooManyRequests, "deny")
		r.blockResponse(w, req, s, http.StatusTooManyRequests, d.Detail)
		return true
	case cc.RateActionBlock:
		finish(http.StatusForbidden, "deny")
		r.blockResponse(w, req, s, http.StatusForbidden, d.Detail)
		return true
	default:
		return false
	}
}

func waitingRoomCookieName(s *Site) string {
	if s != nil && s.wr != nil && s.wr.CookieName() != "" {
		return s.wr.CookieName()
	}
	return "fbi_wr_session"
}

func responseSetCookieValue(w http.ResponseWriter, name string) string {
	if w == nil || name == "" {
		return ""
	}
	prefix := name + "="
	var val string
	for _, sc := range w.Header().Values("Set-Cookie") {
		if !strings.HasPrefix(sc, prefix) {
			continue
		}
		rest := sc[len(prefix):]
		if semi := strings.IndexByte(rest, ';'); semi >= 0 {
			rest = rest[:semi]
		}
		val = rest
	}
	return val
}

// replayBinding derives the client binding string for 17C.4 nonces from the incoming request.
func replayBinding(req *http.Request, s *Site) string {
	sid := cookieValue(req, "fbi_sid")
	if sid == "" {
		sid = cookieValue(req, waitingRoomCookieName(s))
	}
	if sid == "" {
		sum := sha256.Sum256([]byte(req.UserAgent()))
		sid = "ua:" + hex.EncodeToString(sum[:8])
	}
	return s.Cfg.ID + "|" + sid
}

// replayBindingForResponse derives the client binding string when issuing a 17C.4 nonce,
// preferring any session / waiting-room cookie newly set on this response so the client's
// immediately following request verifies cleanly.
func replayBindingForResponse(w http.ResponseWriter, req *http.Request, s *Site) string {
	sid := responseSetCookieValue(w, "fbi_sid")
	if sid == "" {
		sid = cookieValue(req, "fbi_sid")
	}
	if sid == "" {
		wrName := waitingRoomCookieName(s)
		sid = responseSetCookieValue(w, wrName)
		if sid == "" {
			sid = cookieValue(req, wrName)
		}
	}
	if sid == "" {
		sum := sha256.Sum256([]byte(req.UserAgent()))
		sid = "ua:" + hex.EncodeToString(sum[:8])
	}
	return s.Cfg.ID + "|" + sid
}

// evaluateReplay verifies 17C.4 anti-replay nonces on protected requests.
func (r *Runtime) evaluateReplay(req *http.Request, s *Site, t *tx.Transaction) replay.Result {
	if s == nil || s.replay == nil || !s.replay.Enabled() {
		return replay.Result{Verdict: replay.VerdictBypass, Action: "allow"}
	}
	nonce := req.Header.Get(replay.HeaderName)
	if nonce == "" {
		// Check form body parameter if already parsed into transaction args.
		for _, p := range t.Args.All {
			if p.Name == replay.FormFieldName && p.Value != "" {
				nonce = p.Value
				break
			}
		}
	}
	res := s.replay.Verify(req.Method, req.URL.Path, replayBinding(req, s), nonce)
	if res.Verdict != replay.VerdictBypass {
		t.SetTX("replay_verdict", string(res.Verdict))
		t.SetTX("replay_reason", res.Reason)
	}
	return res
}

// injectReplayNonce attaches a fresh one-time nonce to eligible responses (17C.4.2).
func (r *Runtime) injectReplayNonce(w http.ResponseWriter, req *http.Request, s *Site, respHeader http.Header, body []byte, hasBody, cut bool) []byte {
	if s == nil || s.replay == nil || !s.replay.Enabled() {
		return body
	}
	if replay.ShouldSkipResponseInjection(req, respHeader) {
		return body
	}
	nonce := s.replay.Issue(replayBindingForResponse(w, req, s))
	if nonce == "" {
		return body
	}
	w.Header().Set(replay.HeaderName, nonce)
	if hasBody && !cut && strings.Contains(strings.ToLower(respHeader.Get("Content-Type")), "text/html") {
		if nb, changed := replay.InjectHTML(body, nonce, s.replay.InjectMode()); changed {
			return nb
		}
	}
	return body
}

// --- Management plane helpers (used by internal/admin via optional interface) ---

func (r *Runtime) findSite(siteID string) *Site {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, s := range r.sites {
		if s.Cfg.ID == siteID {
			return s
		}
	}
	return nil
}

// WaitingRoomStats returns live waiting room statistics for a site.
func (r *Runtime) WaitingRoomStats(siteID string) (waitingroom.Stats, bool) {
	s := r.findSite(siteID)
	if s == nil {
		return waitingroom.Stats{}, false
	}
	if s.wr == nil {
		return waitingroom.Stats{SiteID: siteID, Enabled: false}, true
	}
	return s.wr.Stats(), true
}

// DrainWaitingRoom releases all queued visitors for a site immediately.
func (r *Runtime) DrainWaitingRoom(siteID string) (int, bool) {
	s := r.findSite(siteID)
	if s == nil {
		return 0, false
	}
	if s.wr == nil {
		return 0, true
	}
	return s.wr.Drain(), true
}

// RateLimitLogs returns recent 17C.3 rate-limit hit logs.
func (r *Runtime) RateLimitLogs(siteID, ipFilter string, limit int) []cc.RateLogEntry {
	var out []cc.RateLogEntry
	if siteID != "" {
		if s := r.findSite(siteID); s != nil && s.rl != nil {
			out = append(out, s.rl.ListLogs(siteID, ipFilter, limit)...)
		}
	}
	r.mu.RLock()
	grl := r.globalRL
	r.mu.RUnlock()
	if grl != nil {
		out = append(out, grl.ListLogs(siteID, ipFilter, limit)...)
	}
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

// UnbanRateLimitIP lifts active rate-limit penalties for an IP (site-specific or global).
func (r *Runtime) UnbanRateLimitIP(siteID, ip string) int {
	a, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return 0
	}
	removed := 0
	if siteID != "" {
		if s := r.findSite(siteID); s != nil && s.rl != nil {
			removed += s.rl.UnbanByIP(a)
		}
		if s := r.findSite(siteID); s != nil && s.ccm != nil && s.ccm.Unban(a) {
			removed++
		}
	} else {
		for _, s := range r.Sites() {
			if s.rl != nil {
				removed += s.rl.UnbanByIP(a)
			}
		}
		if r.ccm != nil && r.ccm.Unban(a) {
			removed++
		}
	}
	r.mu.RLock()
	grl := r.globalRL
	r.mu.RUnlock()
	if grl != nil {
		removed += grl.UnbanByIP(a)
	}
	return removed
}

// UnbanRateLimitAll lifts all active penalties for a site (or globally if siteID=="").
func (r *Runtime) UnbanRateLimitAll(siteID string) int {
	removed := 0
	if siteID != "" {
		if s := r.findSite(siteID); s != nil && s.rl != nil {
			removed += s.rl.UnbanAll()
		}
		return removed
	}
	for _, s := range r.Sites() {
		if s.rl != nil {
			removed += s.rl.UnbanAll()
		}
	}
	r.mu.RLock()
	grl := r.globalRL
	r.mu.RUnlock()
	if grl != nil {
		removed += grl.UnbanAll()
	}
	return removed
}

// ReplayStats returns live 17C.4 anti-replay statistics for a site.
func (r *Runtime) ReplayStats(siteID string) (replay.Stats, bool) {
	s := r.findSite(siteID)
	if s == nil {
		return replay.Stats{}, false
	}
	if s.replay == nil {
		return replay.Stats{Enabled: false}, true
	}
	return s.replay.Stats(), true
}

// AllWaitingRoomStats returns live 17C.2 waiting room metrics for every configured site.
func (r *Runtime) AllWaitingRoomStats() []waitingroom.Stats {
	sites := r.Sites()
	out := make([]waitingroom.Stats, 0, len(sites))
	for _, s := range sites {
		if s.wr != nil {
			out = append(out, s.wr.Stats())
		}
	}
	return out
}

// AllRateLimitStats returns global and per-site 17C.3 rate-limiter metrics.
func (r *Runtime) AllRateLimitStats() (*cc.RateLimiterStats, map[string]cc.RateLimiterStats) {
	r.mu.RLock()
	grl := r.globalRL
	sites := append([]*Site(nil), r.sites...)
	r.mu.RUnlock()

	var global *cc.RateLimiterStats
	if grl != nil {
		st := grl.Stats()
		global = &st
	}
	perSite := make(map[string]cc.RateLimiterStats)
	for _, s := range sites {
		if s.rl != nil {
			perSite[s.Cfg.ID] = s.rl.Stats()
		}
	}
	return global, perSite
}

// AllReplayStats returns live 17C.4 anti-replay metrics keyed by site ID.
func (r *Runtime) AllReplayStats() map[string]replay.Stats {
	sites := r.Sites()
	out := make(map[string]replay.Stats)
	for _, s := range sites {
		if s.replay != nil {
			out[s.Cfg.ID] = s.replay.Stats()
		}
	}
	return out
}

// ensure compile-time usage of config and time
var _ = config.EffectiveWaitingRoom
var _ = time.Second
