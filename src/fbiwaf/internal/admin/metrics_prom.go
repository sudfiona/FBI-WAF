package admin

import (
	"fmt"
	"net/http"
	"sort"
	"strings"

	"fbiwaf/internal/cc"
	"fbiwaf/internal/customrules"
	"fbiwaf/internal/replay"
	"fbiwaf/internal/waitingroom"
)

// trafficMetricsRuntime is optionally implemented by *site.Runtime to supply
// 17C.2 (Waiting Room), 17C.3 (Rate Limit), and 17C.4 (Anti-Replay) metrics.
type customRulesMetricsRuntime interface {
	AllCustomRuleStats() (customrules.EngineStats, map[string]customrules.EngineStats, customrules.PenaltyStats)
}
// 17C.2 (Waiting Room), 17C.3 (Rate Limit), and 17C.4 (Anti-Replay) metrics.
type trafficMetricsRuntime interface {
	AllWaitingRoomStats() []waitingroom.Stats
	AllRateLimitStats() (*cc.RateLimiterStats, map[string]cc.RateLimiterStats)
	AllReplayStats() map[string]replay.Stats
}

// handleMetrics exposes Prometheus text exposition format (0.0.4) at GET /metrics.
// Requires either valid admin Basic auth or root Bearer API token (and respects ManagementAllowedCIDR).
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ip := peerIP(r)
	key := "metrics:" + ip.String()
	now := s.now()
	if !s.lim.allow(key, now) {
		w.Header().Set("Retry-After", "60")
		http.Error(w, "too many authentication failures", http.StatusTooManyRequests)
		return
	}
	cfg := s.rt.Config()
	if cfg == nil {
		http.Error(w, "config unavailable", http.StatusServiceUnavailable)
		return
	}
	if !v1AllowedIP(ip, cfg.Admin.ManagementAllowedCIDR) {
		s.lim.fail(key, now)
		http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
		return
	}

	authed := false
	authHdr := r.Header.Get("Authorization")
	if strings.HasPrefix(strings.ToLower(authHdr), "bearer ") {
		tok := strings.TrimSpace(authHdr[7:])
		if len(cfg.Admin.APIToken) >= 32 && ConstantTimeEqual(tok, cfg.Admin.APIToken) {
			authed = true
		}
	}
	if !authed && checkAccess(r, ip, cfg) == 0 {
		authed = true
	}
	if !authed {
		s.lim.fail(key, now)
		w.Header().Set("WWW-Authenticate", `Basic realm="FBI-WAF Metrics", charset="UTF-8"`)
		http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
		return
	}
	s.lim.reset(key)

	var b strings.Builder

	// --- Legacy CC metrics ---
	limited, banned, passed, tracked := s.rt.CCStats()
	b.WriteString("# HELP fbiwaf_cc_requests_total Total requests evaluated by legacy CC limiter.\n")
	b.WriteString("# TYPE fbiwaf_cc_requests_total counter\n")
	fmt.Fprintf(&b, "fbiwaf_cc_requests_total{outcome=\"limited\"} %d\n", limited)
	fmt.Fprintf(&b, "fbiwaf_cc_requests_total{outcome=\"banned\"} %d\n", banned)
	fmt.Fprintf(&b, "fbiwaf_cc_requests_total{outcome=\"passed\"} %d\n", passed)
	b.WriteString("# HELP fbiwaf_cc_tracked_ips Current number of IPs tracked by legacy CC limiter.\n")
	b.WriteString("# TYPE fbiwaf_cc_tracked_ips gauge\n")
	fmt.Fprintf(&b, "fbiwaf_cc_tracked_ips %d\n", tracked)

	if tm, ok := s.rt.(trafficMetricsRuntime); ok {
		writeWaitingRoomMetrics(&b, tm.AllWaitingRoomStats())
		globalRL, siteRL := tm.AllRateLimitStats()
		writeRateLimitMetrics(&b, globalRL, siteRL)
		writeReplayMetrics(&b, tm.AllReplayStats())
	}
	if crm, ok := s.rt.(customRulesMetricsRuntime); ok {
		gCR, sCR, pSt := crm.AllCustomRuleStats()
		writeCustomRulesMetrics(&b, gCR, sCR, pSt)
	}

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write([]byte(b.String()))
	}
}

func promLabel(v string) string {
	v = strings.ReplaceAll(v, `\`, `\\`)
	v = strings.ReplaceAll(v, "\n", `\n`)
	v = strings.ReplaceAll(v, `"`, `\"`)
	return v
}

func boolGauge(v bool) int {
	if v {
		return 1
	}
	return 0
}

func writeWaitingRoomMetrics(b *strings.Builder, list []waitingroom.Stats) {
	if len(list) == 0 {
		return
	}
	sort.Slice(list, func(i, j int) bool { return list[i].SiteID < list[j].SiteID })

	b.WriteString("# HELP fbiwaf_waiting_room_enabled Whether waiting room is enabled for the site.\n")
	b.WriteString("# TYPE fbiwaf_waiting_room_enabled gauge\n")
	for _, st := range list {
		fmt.Fprintf(b, "fbiwaf_waiting_room_enabled{site=\"%s\"} %d\n", promLabel(st.SiteID), boolGauge(st.Enabled))
	}

	b.WriteString("# HELP fbiwaf_waiting_room_active_sessions Current active sessions inside the waiting room.\n")
	b.WriteString("# TYPE fbiwaf_waiting_room_active_sessions gauge\n")
	for _, st := range list {
		fmt.Fprintf(b, "fbiwaf_waiting_room_active_sessions{site=\"%s\"} %d\n", promLabel(st.SiteID), st.ActiveCount)
	}

	b.WriteString("# HELP fbiwaf_waiting_room_max_active_sessions Configured concurrent active session cap.\n")
	b.WriteString("# TYPE fbiwaf_waiting_room_max_active_sessions gauge\n")
	for _, st := range list {
		fmt.Fprintf(b, "fbiwaf_waiting_room_max_active_sessions{site=\"%s\"} %d\n", promLabel(st.SiteID), st.MaxActive)
	}

	b.WriteString("# HELP fbiwaf_waiting_room_queued_sessions Current number of visitors waiting in FIFO queue.\n")
	b.WriteString("# TYPE fbiwaf_waiting_room_queued_sessions gauge\n")
	for _, st := range list {
		fmt.Fprintf(b, "fbiwaf_waiting_room_queued_sessions{site=\"%s\"} %d\n", promLabel(st.SiteID), st.QueuedCount)
	}

	b.WriteString("# HELP fbiwaf_waiting_room_max_queue_size Configured maximum waiting queue capacity.\n")
	b.WriteString("# TYPE fbiwaf_waiting_room_max_queue_size gauge\n")
	for _, st := range list {
		fmt.Fprintf(b, "fbiwaf_waiting_room_max_queue_size{site=\"%s\"} %d\n", promLabel(st.SiteID), st.MaxQueueSize)
	}

	b.WriteString("# HELP fbiwaf_waiting_room_peak_active_sessions Historical peak active sessions.\n")
	b.WriteString("# TYPE fbiwaf_waiting_room_peak_active_sessions gauge\n")
	for _, st := range list {
		fmt.Fprintf(b, "fbiwaf_waiting_room_peak_active_sessions{site=\"%s\"} %d\n", promLabel(st.SiteID), st.PeakActive)
	}

	b.WriteString("# HELP fbiwaf_waiting_room_average_wait_seconds Average observed queue wait duration in seconds.\n")
	b.WriteString("# TYPE fbiwaf_waiting_room_average_wait_seconds gauge\n")
	for _, st := range list {
		fmt.Fprintf(b, "fbiwaf_waiting_room_average_wait_seconds{site=\"%s\"} %d\n", promLabel(st.SiteID), st.AverageWaitSec)
	}

	b.WriteString("# HELP fbiwaf_waiting_room_events_total Cumulative waiting room lifecycle events.\n")
	b.WriteString("# TYPE fbiwaf_waiting_room_events_total counter\n")
	for _, st := range list {
		s := promLabel(st.SiteID)
		fmt.Fprintf(b, "fbiwaf_waiting_room_events_total{site=\"%s\",event=\"admitted\"} %d\n", s, st.AdmittedTotal)
		fmt.Fprintf(b, "fbiwaf_waiting_room_events_total{site=\"%s\",event=\"queued\"} %d\n", s, st.QueuedTotal)
		fmt.Fprintf(b, "fbiwaf_waiting_room_events_total{site=\"%s\",event=\"timeout\"} %d\n", s, st.TimeoutTotal)
		fmt.Fprintf(b, "fbiwaf_waiting_room_events_total{site=\"%s\",event=\"rejected_full\"} %d\n", s, st.RejectedTotal)
		fmt.Fprintf(b, "fbiwaf_waiting_room_events_total{site=\"%s\",event=\"bypass\"} %d\n", s, st.BypassTotal)
		fmt.Fprintf(b, "fbiwaf_waiting_room_events_total{site=\"%s\",event=\"forged\"} %d\n", s, st.ForgedTotal)
		fmt.Fprintf(b, "fbiwaf_waiting_room_events_total{site=\"%s\",event=\"drained\"} %d\n", s, st.DrainedTotal)
	}
}

func writeRateLimitMetrics(b *strings.Builder, global *cc.RateLimiterStats, perSite map[string]cc.RateLimiterStats) {
	if global == nil && len(perSite) == 0 {
		return
	}
	type row struct {
		scope string
		site  string
		st    cc.RateLimiterStats
	}
	var rows []row
	if global != nil {
		rows = append(rows, row{scope: "global", site: "", st: *global})
	}
	ids := make([]string, 0, len(perSite))
	for id := range perSite {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		rows = append(rows, row{scope: "site", site: id, st: perSite[id]})
	}

	b.WriteString("# HELP fbiwaf_rate_limit_enabled Whether rate limiter is enabled.\n")
	b.WriteString("# TYPE fbiwaf_rate_limit_enabled gauge\n")
	for _, r := range rows {
		fmt.Fprintf(b, "fbiwaf_rate_limit_enabled{scope=\"%s\",site=\"%s\"} %d\n", r.scope, promLabel(r.site), boolGauge(r.st.Enabled))
	}

	b.WriteString("# HELP fbiwaf_rate_limit_rules Number of configured rate limit rules.\n")
	b.WriteString("# TYPE fbiwaf_rate_limit_rules gauge\n")
	for _, r := range rows {
		fmt.Fprintf(b, "fbiwaf_rate_limit_rules{scope=\"%s\",site=\"%s\"} %d\n", r.scope, promLabel(r.site), r.st.RulesCount)
	}

	b.WriteString("# HELP fbiwaf_rate_limit_tracked_keys Current number of tracked sliding-window keys.\n")
	b.WriteString("# TYPE fbiwaf_rate_limit_tracked_keys gauge\n")
	for _, r := range rows {
		fmt.Fprintf(b, "fbiwaf_rate_limit_tracked_keys{scope=\"%s\",site=\"%s\"} %d\n", r.scope, promLabel(r.site), r.st.TrackedKeys)
	}

	b.WriteString("# HELP fbiwaf_rate_limit_active_penalties Current active bans/challenges in rate limit penalty table.\n")
	b.WriteString("# TYPE fbiwaf_rate_limit_active_penalties gauge\n")
	for _, r := range rows {
		fmt.Fprintf(b, "fbiwaf_rate_limit_active_penalties{scope=\"%s\",site=\"%s\"} %d\n", r.scope, promLabel(r.site), r.st.ActivePenalties)
	}

	b.WriteString("# HELP fbiwaf_rate_limit_ban_cap Configured maximum penalty table capacity.\n")
	b.WriteString("# TYPE fbiwaf_rate_limit_ban_cap gauge\n")
	for _, r := range rows {
		fmt.Fprintf(b, "fbiwaf_rate_limit_ban_cap{scope=\"%s\",site=\"%s\"} %d\n", r.scope, promLabel(r.site), r.st.BanCap)
	}

	b.WriteString("# HELP fbiwaf_rate_limit_evaluated_total Total requests evaluated by rate limiter.\n")
	b.WriteString("# TYPE fbiwaf_rate_limit_evaluated_total counter\n")
	for _, r := range rows {
		fmt.Fprintf(b, "fbiwaf_rate_limit_evaluated_total{scope=\"%s\",site=\"%s\"} %d\n", r.scope, promLabel(r.site), r.st.EvaluatedTotal)
	}

	actions := []cc.RateAction{cc.RateActionChallenge, cc.RateActionBlock, cc.RateActionBan, cc.RateActionThrottle, cc.RateActionObserve}
	b.WriteString("# HELP fbiwaf_rate_limit_triggered_total Total rate limit hits by action.\n")
	b.WriteString("# TYPE fbiwaf_rate_limit_triggered_total counter\n")
	for _, r := range rows {
		for _, a := range actions {
			fmt.Fprintf(b, "fbiwaf_rate_limit_triggered_total{scope=\"%s\",site=\"%s\",action=\"%s\"} %d\n", r.scope, promLabel(r.site), string(a), r.st.TriggeredTotal[a])
		}
	}

	b.WriteString("# HELP fbiwaf_rate_limit_ban_cap_reached_total Total times penalty table reached hard cap.\n")
	b.WriteString("# TYPE fbiwaf_rate_limit_ban_cap_reached_total counter\n")
	for _, r := range rows {
		fmt.Fprintf(b, "fbiwaf_rate_limit_ban_cap_reached_total{scope=\"%s\",site=\"%s\"} %d\n", r.scope, promLabel(r.site), r.st.BanCapReachedTotal)
	}

	b.WriteString("# HELP fbiwaf_rate_limit_unbanned_total Total penalties lifted via one-click unban.\n")
	b.WriteString("# TYPE fbiwaf_rate_limit_unbanned_total counter\n")
	for _, r := range rows {
		fmt.Fprintf(b, "fbiwaf_rate_limit_unbanned_total{scope=\"%s\",site=\"%s\"} %d\n", r.scope, promLabel(r.site), r.st.UnbannedTotal)
	}
}

func writeReplayMetrics(b *strings.Builder, perSite map[string]replay.Stats) {
	if len(perSite) == 0 {
		return
	}
	ids := make([]string, 0, len(perSite))
	for id := range perSite {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	b.WriteString("# HELP fbiwaf_replay_protection_enabled Whether anti-replay protection is enabled.\n")
	b.WriteString("# TYPE fbiwaf_replay_protection_enabled gauge\n")
	for _, id := range ids {
		fmt.Fprintf(b, "fbiwaf_replay_protection_enabled{site=\"%s\"} %d\n", promLabel(id), boolGauge(perSite[id].Enabled))
	}

	b.WriteString("# HELP fbiwaf_replay_protection_active_nonces Current active hashed nonces in store.\n")
	b.WriteString("# TYPE fbiwaf_replay_protection_active_nonces gauge\n")
	for _, id := range ids {
		fmt.Fprintf(b, "fbiwaf_replay_protection_active_nonces{site=\"%s\"} %d\n", promLabel(id), perSite[id].ActiveNonces)
	}

	b.WriteString("# HELP fbiwaf_replay_protection_events_total Cumulative anti-replay events.\n")
	b.WriteString("# TYPE fbiwaf_replay_protection_events_total counter\n")
	for _, id := range ids {
		st := perSite[id]
		s := promLabel(id)
		fmt.Fprintf(b, "fbiwaf_replay_protection_events_total{site=\"%s\",event=\"issued\"} %d\n", s, st.IssuedTotal)
		fmt.Fprintf(b, "fbiwaf_replay_protection_events_total{site=\"%s\",event=\"valid\"} %d\n", s, st.ValidTotal)
		fmt.Fprintf(b, "fbiwaf_replay_protection_events_total{site=\"%s\",event=\"grace\"} %d\n", s, st.GraceTotal)
		fmt.Fprintf(b, "fbiwaf_replay_protection_events_total{site=\"%s\",event=\"replay\"} %d\n", s, st.ReplayTotal)
		fmt.Fprintf(b, "fbiwaf_replay_protection_events_total{site=\"%s\",event=\"missing\"} %d\n", s, st.MissingTotal)
		fmt.Fprintf(b, "fbiwaf_replay_protection_events_total{site=\"%s\",event=\"evicted\"} %d\n", s, st.EvictedTotal)
	}
}

func writeCustomRulesMetrics(b *strings.Builder, global customrules.EngineStats, perSite map[string]customrules.EngineStats, pen customrules.PenaltyStats) {
	if global.TotalRules == 0 && len(perSite) == 0 && pen.ActivePenalties == 0 && pen.AddedTotal == 0 {
		return
	}
	type row struct {
		scope string
		site  string
		st    customrules.EngineStats
	}
	var rows []row
	if global.TotalRules > 0 {
		rows = append(rows, row{scope: "global", site: "", st: global})
	}
	ids := make([]string, 0, len(perSite))
	for id := range perSite {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		rows = append(rows, row{scope: "site", site: id, st: perSite[id]})
	}

	if len(rows) > 0 {
		b.WriteString("# HELP fbiwaf_custom_rules_total Number of configured custom rules.\n")
		b.WriteString("# TYPE fbiwaf_custom_rules_total gauge\n")
		for _, r := range rows {
			fmt.Fprintf(b, "fbiwaf_custom_rules_total{scope=\"%s\",site=\"%s\"} %d\n", r.scope, promLabel(r.site), r.st.TotalRules)
		}

		b.WriteString("# HELP fbiwaf_custom_rules_evaluated_total Total requests evaluated by custom rules.\n")
		b.WriteString("# TYPE fbiwaf_custom_rules_evaluated_total counter\n")
		for _, r := range rows {
			fmt.Fprintf(b, "fbiwaf_custom_rules_evaluated_total{scope=\"%s\",site=\"%s\"} %d\n", r.scope, promLabel(r.site), r.st.Evaluations)
		}

		actions := []string{"whitelist", "allow", "blacklist", "block", "penalty", "challenge", "auth", "redirect", "log"}
		b.WriteString("# HELP fbiwaf_custom_rules_hits_total Total custom rule hits by action.\n")
		b.WriteString("# TYPE fbiwaf_custom_rules_hits_total counter\n")
		for _, r := range rows {
			for _, a := range actions {
				fmt.Fprintf(b, "fbiwaf_custom_rules_hits_total{scope=\"%s\",site=\"%s\",action=\"%s\"} %d\n", r.scope, promLabel(r.site), a, r.st.HitsByAction[a])
			}
		}
	}

	b.WriteString("# HELP fbiwaf_custom_rules_active_penalties Current active entries in custom rules penalty list.\n")
	b.WriteString("# TYPE fbiwaf_custom_rules_active_penalties gauge\n")
	fmt.Fprintf(b, "fbiwaf_custom_rules_active_penalties %d\n", pen.ActivePenalties)
	b.WriteString("# HELP fbiwaf_custom_rules_penalty_cap_reached_total Total times custom rules penalty table hit hard cap.\n")
	b.WriteString("# TYPE fbiwaf_custom_rules_penalty_cap_reached_total counter\n")
	fmt.Fprintf(b, "fbiwaf_custom_rules_penalty_cap_reached_total %d\n", pen.CapReachedTotal)
}
