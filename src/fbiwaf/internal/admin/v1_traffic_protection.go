package admin

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/cc"
	"fbiwaf/internal/config"
	"fbiwaf/internal/replay"
	"fbiwaf/internal/waitingroom"
)

type trafficProtectionRuntime interface {
	WaitingRoomStats(siteID string) (waitingroom.Stats, bool)
	DrainWaitingRoom(siteID string) (int, bool)
	RateLimitLogs(siteID, ipFilter string, limit int) []cc.RateLogEntry
	UnbanRateLimitIP(siteID, ip string) int
	UnbanRateLimitAll(siteID string) int
	ReplayStats(siteID string) (replay.Stats, bool)
}

func (s *Server) trafficRuntime() trafficProtectionRuntime {
	if rt, ok := s.rt.(trafficProtectionRuntime); ok {
		return rt
	}
	return nil
}

// --- 17C.2 Waiting Room APIs ---

func (s *Server) v1SiteWaitingRoom(w http.ResponseWriter, r *http.Request, siteID string) {
	if !v1Method(w, r, "GET", "PUT") {
		return
	}
	cfg := s.rt.Config()
	idx := siteIndex(cfg, siteID)
	if idx < 0 {
		v1Error(w, 404, "site not found")
		return
	}
	if r.Method == "GET" {
		eff := config.EffectiveWaitingRoom(cfg.Sites[idx].WaitingRoom)
		var stats waitingroom.Stats
		if tr := s.trafficRuntime(); tr != nil {
			stats, _ = tr.WaitingRoomStats(siteID)
		}
		v1JSON(w, 200, "ok", map[string]any{
			"site_id": siteID,
			"config":  eff,
			"stats":   stats,
		})
		return
	}
	var in config.WaitingRoomConfig
	if !v1Decode(w, r, &in) {
		return
	}
	if err := config.ValidateWaitingRoom(&in); err != nil {
		v1Error(w, 400, err.Error())
		return
	}
	err := s.mutate(func(c *config.Config) error {
		i := siteIndex(c, siteID)
		if i < 0 {
			return errNotFound
		}
		cp := in
		c.Sites[i].WaitingRoom = &cp
		return nil
	})
	if err == nil && s.rt.Log() != nil {
		s.rt.Log().Write(audit.Event{Kind: "management", Action: "waiting_room_update", Site: siteID, Msg: fmt.Sprintf("enabled=%v max_active=%d", in.Enabled, in.MaxActiveSessions)})
	}
	s.v1Mutation(w, err, config.EffectiveWaitingRoom(&in))
}

func (s *Server) v1SiteWaitingRoomStats(w http.ResponseWriter, r *http.Request, siteID string) {
	if !v1Method(w, r, "GET") {
		return
	}
	tr := s.trafficRuntime()
	if tr == nil {
		v1Error(w, 501, "waiting room runtime unavailable")
		return
	}
	stats, ok := tr.WaitingRoomStats(siteID)
	if !ok {
		v1Error(w, 404, "site not found")
		return
	}
	v1JSON(w, 200, "ok", stats)
}

func (s *Server) v1SiteWaitingRoomDrain(w http.ResponseWriter, r *http.Request, siteID string) {
	if !v1Method(w, r, "POST") {
		return
	}
	var in struct {
		Confirm bool `json:"confirm"`
	}
	if !v1Decode(w, r, &in) {
		return
	}
	if !in.Confirm {
		v1Error(w, 400, "high-risk operation requires confirm=true")
		return
	}
	tr := s.trafficRuntime()
	if tr == nil {
		v1Error(w, 501, "waiting room runtime unavailable")
		return
	}
	released, ok := tr.DrainWaitingRoom(siteID)
	if !ok {
		v1Error(w, 404, "site not found")
		return
	}
	if s.rt.Log() != nil {
		s.rt.Log().Write(audit.Event{Kind: "management", Action: "WAITING_ROOM_DRAIN", Site: siteID, Msg: fmt.Sprintf("drained %d queued sessions", released)})
	}
	v1JSON(w, 200, "ok", map[string]any{"site_id": siteID, "drained": released})
}

// --- 17C.3 Rate Limit APIs ---

func (s *Server) v1SiteRateLimit(w http.ResponseWriter, r *http.Request, siteID string) {
	if !v1Method(w, r, "GET", "PUT") {
		return
	}
	cfg := s.rt.Config()
	idx := siteIndex(cfg, siteID)
	if idx < 0 {
		v1Error(w, 404, "site not found")
		return
	}
	if r.Method == "GET" {
		var cur config.RateLimitConfig
		if cfg.Sites[idx].RateLimit != nil {
			cur = *cfg.Sites[idx].RateLimit
		}
		v1JSON(w, 200, "ok", cur)
		return
	}
	var in config.RateLimitConfig
	if !v1Decode(w, r, &in) {
		return
	}
	if err := config.ValidateRateLimit(&in); err != nil {
		v1Error(w, 400, err.Error())
		return
	}
	err := s.mutate(func(c *config.Config) error {
		i := siteIndex(c, siteID)
		if i < 0 {
			return errNotFound
		}
		cp := in
		c.Sites[i].RateLimit = &cp
		return nil
	})
	if err == nil && s.rt.Log() != nil {
		s.rt.Log().Write(audit.Event{Kind: "management", Action: "rate_limit_update", Site: siteID, Msg: fmt.Sprintf("enabled=%v rules=%d", in.Enabled, len(in.Rules))})
	}
	s.v1Mutation(w, err, in)
}

func (s *Server) v1GlobalRateLimit(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, "GET", "PUT") {
		return
	}
	cfg := s.rt.Config()
	if r.Method == "GET" {
		var cur config.RateLimitConfig
		if cfg.RateLimit != nil {
			cur = *cfg.RateLimit
		}
		v1JSON(w, 200, "ok", cur)
		return
	}
	var in config.RateLimitConfig
	if !v1Decode(w, r, &in) {
		return
	}
	if err := config.ValidateRateLimit(&in); err != nil {
		v1Error(w, 400, err.Error())
		return
	}
	err := s.mutate(func(c *config.Config) error {
		cp := in
		c.RateLimit = &cp
		return nil
	})
	if err == nil && s.rt.Log() != nil {
		s.rt.Log().Write(audit.Event{Kind: "management", Action: "global_rate_limit_update", Msg: fmt.Sprintf("enabled=%v rules=%d", in.Enabled, len(in.Rules))})
	}
	s.v1Mutation(w, err, in)
}

func (s *Server) v1RateLimitLogs(w http.ResponseWriter, r *http.Request, siteID string) {
	if !v1Method(w, r, "GET") {
		return
	}
	tr := s.trafficRuntime()
	if tr == nil {
		v1Error(w, 501, "rate limit runtime unavailable")
		return
	}
	if siteID != "" && siteIndex(s.rt.Config(), siteID) < 0 {
		v1Error(w, 404, "site not found")
		return
	}
	ipFilter := strings.TrimSpace(r.URL.Query().Get("ip"))
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 500 {
			limit = n
		}
	}
	logs := tr.RateLimitLogs(siteID, ipFilter, limit)
	if logs == nil {
		logs = []cc.RateLogEntry{}
	}
	v1JSON(w, 200, "ok", map[string]any{"items": logs, "count": len(logs)})
}

func (s *Server) v1RateLimitUnban(w http.ResponseWriter, r *http.Request, siteID string) {
	if !v1Method(w, r, "POST") {
		return
	}
	if siteID != "" && siteIndex(s.rt.Config(), siteID) < 0 {
		v1Error(w, 404, "site not found")
		return
	}
	var in struct {
		IP      string `json:"ip"`
		All     bool   `json:"all"`
		Confirm bool   `json:"confirm"`
	}
	if !v1Decode(w, r, &in) {
		return
	}
	tr := s.trafficRuntime()
	if tr == nil {
		v1Error(w, 501, "rate limit runtime unavailable")
		return
	}
	if in.All {
		if !in.Confirm {
			v1Error(w, 400, "unban all requires confirm=true")
			return
		}
		n := tr.UnbanRateLimitAll(siteID)
		if s.rt.Log() != nil {
			s.rt.Log().Write(audit.Event{Kind: "management", Action: "CC_UNBAN", Site: siteID, Msg: fmt.Sprintf("unbanned all (%d entries)", n)})
		}
		v1JSON(w, 200, "ok", map[string]any{"unbanned": n})
		return
	}
	if strings.TrimSpace(in.IP) == "" {
		v1Error(w, 400, "ip or all=true is required")
		return
	}
	n := tr.UnbanRateLimitIP(siteID, in.IP)
	if s.rt.Log() != nil {
		s.rt.Log().Write(audit.Event{Kind: "management", Action: "CC_UNBAN", Site: siteID, ClientIP: in.IP, Msg: fmt.Sprintf("unbanned %d entries", n)})
	}
	v1JSON(w, 200, "ok", map[string]any{"ip": in.IP, "unbanned": n})
}

// --- 17C.4 Replay Protection APIs ---

func (s *Server) v1SiteReplayProtection(w http.ResponseWriter, r *http.Request, siteID string) {
	if !v1Method(w, r, "GET", "PUT") {
		return
	}
	cfg := s.rt.Config()
	idx := siteIndex(cfg, siteID)
	if idx < 0 {
		v1Error(w, 404, "site not found")
		return
	}
	if r.Method == "GET" {
		eff := config.EffectiveReplayProtection(cfg.Sites[idx].ReplayProtection)
		var stats replay.Stats
		if tr := s.trafficRuntime(); tr != nil {
			stats, _ = tr.ReplayStats(siteID)
		}
		v1JSON(w, 200, "ok", map[string]any{
			"site_id": siteID,
			"config":  eff,
			"stats":   stats,
		})
		return
	}
	var in config.ReplayProtectionConfig
	if !v1Decode(w, r, &in) {
		return
	}
	if err := config.ValidateReplayProtection(&in); err != nil {
		v1Error(w, 400, err.Error())
		return
	}
	err := s.mutate(func(c *config.Config) error {
		i := siteIndex(c, siteID)
		if i < 0 {
			return errNotFound
		}
		cp := in
		c.Sites[i].ReplayProtection = &cp
		return nil
	})
	if err == nil && s.rt.Log() != nil {
		s.rt.Log().Write(audit.Event{Kind: "management", Action: "replay_protection_update", Site: siteID, Msg: fmt.Sprintf("enabled=%v compat=%s", in.Enabled, in.CompatMode)})
	}
	s.v1Mutation(w, err, config.EffectiveReplayProtection(&in))
}

func (s *Server) v1SiteReplayProtectionStats(w http.ResponseWriter, r *http.Request, siteID string) {
	if !v1Method(w, r, "GET") {
		return
	}
	tr := s.trafficRuntime()
	if tr == nil {
		v1Error(w, 501, "replay protection runtime unavailable")
		return
	}
	stats, ok := tr.ReplayStats(siteID)
	if !ok {
		v1Error(w, 404, "site not found")
		return
	}
	v1JSON(w, 200, "ok", stats)
}
