package admin

import (
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"fbiwaf/internal/config"
	"fbiwaf/internal/fusion"
)

func (s *Server) v1Blacklist(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, "GET", "POST", "DELETE") {
		return
	}
	center := s.fusionCenter()
	if r.Method == "GET" {
		rows := make([]any, 0)
		for _, ip := range s.rt.Config().ACL.IPBlacklist {
			rows = append(rows, map[string]any{"ip": ip, "site_id": "", "manual": true, "storage": "config", "expires_at": nil})
		}
		if center != nil {
			for _, b := range center.Bans() {
				rows = append(rows, b)
			}
		}
		v1JSON(w, 200, "ok", map[string]any{"blacklist": rows, "cc_bans": s.rt.CCBans(), "temporary_storage": "memory_bounded"})
		return
	}
	var in struct {
		IP     string `json:"ip"`
		SiteID string `json:"site_id"`
		TTLSec int64  `json:"ttl_sec"`
		Reason string `json:"reason"`
	}
	if !v1Decode(w, r, &in) {
		return
	}
	if !validCIDROrIP(in.IP) || len(in.Reason) > 512 || in.TTLSec < 0 || in.TTLSec > 86400*30 {
		v1Error(w, 400, "invalid IP/CIDR, reason or TTL (0-2592000)")
		return
	}
	if in.SiteID != "" && siteIndex(s.rt.Config(), in.SiteID) < 0 {
		v1Error(w, 404, "site not found")
		return
	}
	if r.Method == "POST" && in.TTLSec > 0 {
		if center == nil {
			v1Error(w, 503, "fusion center unavailable")
			return
		}
		if _, e := netip.ParseAddr(in.IP); e != nil {
			v1Error(w, 400, "temporary bans require a single IP")
			return
		}
		if len(center.Bans()) >= 10000 {
			v1Error(w, 409, "blacklist capacity reached")
			return
		}
		if e := center.AddManualBan(in.SiteID, in.IP, time.Duration(in.TTLSec)*time.Second, in.Reason); e != nil {
			v1Error(w, 400, e.Error())
			return
		}
		v1JSON(w, 200, "ok", map[string]any{"storage": "memory_bounded", "ip": in.IP})
		return
	}
	if r.Method == "POST" && in.SiteID != "" {
		v1Error(w, 400, "persistent manual bans must be global; use ttl_sec for a site ban")
		return
	}
	removed := false
	err := s.mutate(func(c *config.Config) error {
		if r.Method == "POST" {
			for _, ip := range c.ACL.IPBlacklist {
				if ip == in.IP {
					return nil
				}
			}
			if len(c.ACL.IPBlacklist) >= 10000 {
				return fmt.Errorf("blacklist capacity reached")
			}
			c.ACL.IPBlacklist = append(c.ACL.IPBlacklist, in.IP)
			return nil
		}
		if in.SiteID != "" {
			return nil
		}
		rows := make([]string, 0, len(c.ACL.IPBlacklist))
		for _, ip := range c.ACL.IPBlacklist {
			if ip == in.IP {
				removed = true
				continue
			}
			rows = append(rows, ip)
		}
		c.ACL.IPBlacklist = rows
		return nil
	})
	if err == nil && r.Method == "DELETE" {
		if center != nil && center.Unban(in.SiteID, in.IP) {
			removed = true
		}
		if in.SiteID == "" && s.rt.Unban(in.IP) {
			removed = true
		}
		if !removed {
			err = errNotFound
		}
	}
	s.v1Mutation(w, err, map[string]any{"ip": in.IP, "storage": "config"})
}

func v1QueryInt(r *http.Request, name string, def int64) (int64, error) {
	raw := r.URL.Query().Get(name)
	if raw == "" {
		return def, nil
	}
	n, e := strconv.ParseInt(raw, 10, 64)
	if e != nil || n < 0 {
		return 0, fmt.Errorf("invalid %s", name)
	}
	return n, nil
}
func (s *Server) v1Alerts(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, "GET") {
		return
	}
	center := s.fusionCenter()
	if center == nil {
		v1Error(w, 503, "fusion center unavailable")
		return
	}
	start, e := v1QueryInt(r, "start_time", 0)
	if e != nil {
		v1Error(w, 400, e.Error())
		return
	}
	end, e := v1QueryInt(r, "end_time", 0)
	if e != nil || (end > 0 && end < start) {
		v1Error(w, 400, "invalid end_time")
		return
	}
	limit, e := v1QueryInt(r, "limit", 100)
	if e != nil || limit < 1 || limit > 1000 {
		v1Error(w, 400, "limit must be 1-1000")
		return
	}
	offset, e := v1QueryInt(r, "offset", 0)
	if e != nil || offset > 10000 {
		v1Error(w, 400, "invalid offset")
		return
	}
	q := r.URL.Query()
	rows := make([]fusion.Alert, 0)
	total := 0
	for _, a := range center.Alerts() {
		if status := q.Get("status"); status != "" && a.Status != status {
			continue
		}
		if q.Get("trace_id") != "" && a.TraceID != q.Get("trace_id") {
			continue
		}
		if q.Get("site_id") != "" && a.SiteID != q.Get("site_id") {
			continue
		}
		if start > 0 && a.CreatedAt.Unix() < start || end > 0 && a.CreatedAt.Unix() > end {
			continue
		}
		total++
		if int64(total) <= offset || int64(len(rows)) >= limit {
			continue
		}
		rows = append(rows, a)
	}
	v1JSON(w, 200, "ok", map[string]any{"alerts": rows, "total": total, "offset": offset, "limit": limit, "storage": "memory_bounded"})
}
func (s *Server) v1Alert(w http.ResponseWriter, r *http.Request, id string) {
	if !v1Method(w, r, "GET", "PUT") {
		return
	}
	if len(id) == 0 || len(id) > 128 || strings.Contains(id, "/") {
		v1Error(w, 400, "invalid alert id")
		return
	}
	center := s.fusionCenter()
	if center == nil {
		v1Error(w, 503, "fusion center unavailable")
		return
	}
	if r.Method == http.MethodGet {
		alert, ok := center.AlertByID(id)
		if !ok {
			v1Error(w, 404, "alert not found")
			return
		}
		data := map[string]any{"alert": alert, "storage": "memory_bounded", "request_capture_available": false}
		if req, found := center.RequestByAlert(id); found {
			data["request"] = req
			data["request_capture_available"] = true
		} else {
			data["request"] = nil
		}
		v1JSON(w, 200, "ok", data)
		return
	}
	var in struct {
		Status string `json:"status"`
		Note   string `json:"note"`
	}
	if !v1Decode(w, r, &in) {
		return
	}
	if len(in.Note) > 2048 || in.Status != "resolved" && in.Status != "false_positive" && in.Status != "open" && in.Status != "handled" {
		v1Error(w, 400, "status must be open, handled, resolved or false_positive; note max 2048 bytes")
		return
	}
	if e := center.MarkAlert(id, in.Status, in.Note); e != nil {
		status := 409
		if e.Error() == "alert not found" {
			status = 404
		}
		v1Error(w, status, e.Error())
		return
	}
	if alerts := center.Alerts(); len(alerts) > 0 {
		for _, alert := range alerts {
			if alert.ID == id {
				s.NotifyAlert(alert)
				break
			}
		}
	}
	v1JSON(w, 200, "ok", map[string]any{"id": id, "status": in.Status, "storage": "memory_bounded", "feedback": center.FeedbackStatus(), "training_executed": false})
}
func (s *Server) v1Overview(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, "GET") {
		return
	}
	var total, blocked, passed int64
	if lg := s.rt.Log(); lg != nil {
		total, blocked, passed = lg.Stats()
	}
	limited, banned, challenge, tracked := s.rt.CCStats()
	risks := map[string]int{}
	verdicts := map[string]int{}
	types := map[string]int{}
	n := 0
	if center := s.fusionCenter(); center != nil {
		for _, a := range center.Alerts() {
			n++
			risks[strconv.Itoa(int(a.RiskLevel))]++
			verdicts[a.Verdict.String()]++
			for _, e := range a.Evidences {
				types[e.AttackType]++
			}
		}
	}
	data := map[string]any{"version": config.Version, "mode": s.rt.Config().Mode, "uptime_s": int64(time.Since(startedAt).Seconds()), "sites": len(s.rt.Config().Sites), "traffic": map[string]int64{"total": total, "blocked": blocked, "passed": passed}, "cc": map[string]any{"limited": limited, "banned": banned, "challenge_passed": challenge, "tracked_ips": tracked}, "fusion": map[string]any{"available": s.fusionCenter() != nil, "alerts": n, "risk_counts": risks, "verdict_counts": verdicts, "attack_types": types, "storage": "memory_bounded", "scope": "retained_alert_window"}}
	if lg := s.rt.Log(); lg != nil {
		data["audit"] = map[string]any{"disk_failures": lg.DiskFailures(), "dropped": lg.Dropped()}
		metrics := lg.Metrics(time.Now(), time.Minute)
		data["metrics"] = metrics
		data["qps"], data["latency_p50_ms"], data["latency_p95_ms"], data["latency_p99_ms"] = metrics.QPS, metrics.P50, metrics.P95, metrics.P99
	} else {
		data["qps"], data["latency_p50_ms"], data["latency_p95_ms"], data["latency_p99_ms"] = nil, nil, nil, nil
	}
	if center := s.fusionCenter(); center != nil {
		data["probe_ingress"] = center.EventIngressStats()
	}
	if engine := s.rt.Engine(); engine != nil {
		data["rules"] = engine.Stats()
	}
	v1JSON(w, 200, "ok", data)
}

func (s *Server) v1Rules(w http.ResponseWriter, r *http.Request, path string) {
	engine := s.rt.Engine()
	if engine == nil {
		v1Error(w, 503, "rule engine unavailable")
		return
	}
	if path == "/rules" {
		if !v1Method(w, r, "GET", "POST") {
			return
		}
		if r.Method == "POST" {
			s.v1RuleCreate(w, r)
			return
		}
		limit, e := v1QueryInt(r, "limit", 500)
		if e != nil || limit < 1 || limit > 5000 {
			v1Error(w, 400, "limit must be 1-5000")
			return
		}
		v1JSON(w, 200, "ok", map[string]any{"rules": engine.Items(r.URL.Query().Get("q"), r.URL.Query().Get("file"), int(limit)), "stats": engine.Stats()})
		return
	}
	if !v1Method(w, r, "PUT", "DELETE") {
		return
	}
	id := strings.TrimPrefix(path, "/rules/")
	if id == "" || len(id) > 256 || strings.Contains(id, "/") {
		v1Error(w, 400, "invalid rule id")
		return
	}
	found := false
	for _, rule := range engine.Items("", "", 100000) {
		if rule.ID == id {
			found = true
			break
		}
	}
	if !found {
		v1Error(w, 404, "rule not found")
		return
	}
	if r.Method == "DELETE" {
		s.v1RuleDelete(w, r, id)
		return
	}
	var in struct {
		Enabled *bool   `json:"enabled"`
		Content *string `json:"content"`
	}
	if !v1Decode(w, r, &in) {
		return
	}
	if in.Enabled == nil && in.Content == nil {
		v1Error(w, 400, "enabled or content is required")
		return
	}
	if in.Content != nil {
		err := s.v1SaveManagedRule(id, *in.Content, false, false, in.Enabled)
		s.v1Mutation(w, err, map[string]any{"id": id, "saved": true})
		return
	}
	err := s.mutate(func(c *config.Config) error {
		rows := make([]string, 0)
		for _, v := range c.Rules.Disabled {
			if v != id {
				rows = append(rows, v)
			}
		}
		if !*in.Enabled {
			rows = append(rows, id)
		}
		c.Rules.Disabled = rows
		return nil
	})
	if err == nil {
		engine.SetDisabled(s.rt.Config().Rules.Disabled)
	}
	s.v1Mutation(w, err, map[string]any{"id": id, "enabled": *in.Enabled})
}
