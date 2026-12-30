package admin

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/cc"
	"fbiwaf/internal/config"
	"fbiwaf/internal/rules"
	"fbiwaf/internal/update"
)

// ---------- 通用：改配置 -> 落盘 -> 热重载 ----------

// mutate applies fn to a copy of the live config, validates it, saves it and
// hot-reloads. Nothing is written unless every step succeeds, so a rejected
// request never leaves a half-applied config behind.
func (s *Server) mutate(fn func(*config.Config) error) error {
	s.configMu.Lock()
	defer s.configMu.Unlock()
	cur := s.rt.Config()
	// A policy contains maps and nested slices: a shallow copy would mutate the
	// active snapshot before validation or persistence succeeded.
	b, err := json.Marshal(cur)
	if err != nil {
		return err
	}
	var cp config.Config
	if err := json.Unmarshal(b, &cp); err != nil {
		return err
	}
	if err := fn(&cp); err != nil {
		return err
	}
	if err := config.Validate(&cp); err != nil {
		return err
	}
	return s.saveAndReload(&cp)
}

// saveAndReload coordinates two local files using compensation, not a cross-file
// atomic transaction. A crash between saves is reconciled from config on restart.
var errPolicyCommit = errors.New("policy commit unavailable")

func (s *Server) saveAndReload(next *config.Config) error {
	old := s.rt.Config()
	if err := config.Save(next, s.path); err != nil {
		return err
	}
	if checked, ok := s.rt.(interface{ ReloadChecked(*config.Config) error }); ok {
		if err := checked.ReloadChecked(next); err != nil {
			if restoreErr := config.Save(old, s.path); restoreErr != nil {
				log.Printf("[policy] reload failed: %v; config compensation failed: %v", err, restoreErr)
				return fmt.Errorf("%w: %v; config compensation failed: %v", errPolicyCommit, err, restoreErr)
			}
			return fmt.Errorf("%w; previous config restored: %v", errPolicyCommit, err)
		}
		return nil
	}
	s.rt.Reload(next)
	return nil
}

func (s *Server) fail(w http.ResponseWriter, msg string, code int) {
	http.Error(w, msg, code)
}

// ---------- /api/system ----------

var (
	lastCPU cpuSample
	lastQPS qpsSample
	qpsMu   chan struct{} = make(chan struct{}, 1)
	cpuMu   chan struct{} = make(chan struct{}, 1)
)

type cpuSample struct {
	at   time.Time
	idle uint64
	busy uint64
}

type qpsSample struct {
	at    time.Time
	total int64
}

func readCPUTimes() (idle, busy uint64, err error) {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, 0, err
	}
	for _, line := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(line, "cpu ") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 5 {
			return 0, 0, fmt.Errorf("cpu 行格式异常")
		}
		var v [10]uint64
		for i := 0; i < len(f)-1 && i < 10; i++ {
			n, _ := strconv.ParseUint(f[i+1], 10, 64)
			v[i] = n
		}
		// user nice system idle iowait irq softirq steal
		idle = v[3] + v[4]
		busy = v[0] + v[1] + v[2] + v[5] + v[6] + v[7]
		return idle, busy, nil
	}
	return 0, 0, fmt.Errorf("/proc/stat 无 cpu 行")
}

func cpuPercent() float64 {
	cpuMu <- struct{}{}
	defer func() { <-cpuMu }()
	idle, busy, err := readCPUTimes()
	if err != nil {
		return 0
	}
	now := time.Now()
	prev := lastCPU
	if prev.at.IsZero() {
		// First sample: take a short 120ms window so the very first UI load shows real CPU%.
		time.Sleep(120 * time.Millisecond)
		idle2, busy2, err2 := readCPUTimes()
		if err2 != nil {
			lastCPU = cpuSample{at: now, idle: idle, busy: busy}
			return 0
		}
		lastCPU = cpuSample{at: time.Now(), idle: idle2, busy: busy2}
		di := float64(idle2 - idle)
		db := float64(busy2 - busy)
		if di+db <= 0 {
			return 0
		}
		return round1(db / (di + db) * 100)
	}
	lastCPU = cpuSample{at: now, idle: idle, busy: busy}
	di := float64(idle - prev.idle)
	db := float64(busy - prev.busy)
	if di+db <= 0 {
		return 0
	}
	return round1(db / (di + db) * 100)
}

func hostMemInfo() (totalMB, usedMB, usedPct float64) {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, 0, 0
	}
	var totalKB, availKB uint64
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "MemTotal:") {
			f := strings.Fields(line)
			if len(f) >= 2 {
				totalKB, _ = strconv.ParseUint(f[1], 10, 64)
			}
		} else if strings.HasPrefix(line, "MemAvailable:") {
			f := strings.Fields(line)
			if len(f) >= 2 {
				availKB, _ = strconv.ParseUint(f[1], 10, 64)
			}
		}
	}
	if totalKB == 0 {
		return 0, 0, 0
	}
	usedKB := uint64(0)
	if totalKB > availKB {
		usedKB = totalKB - availKB
	}
	totalMB = round1(float64(totalKB) / 1024.0)
	usedMB = round1(float64(usedKB) / 1024.0)
	usedPct = round1(float64(usedKB) / float64(totalKB) * 100.0)
	return totalMB, usedMB, usedPct
}

func loadAvgAll() (l1, l5, l15 float64) {
	b, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0, 0, 0
	}
	f := strings.Fields(string(b))
	if len(f) >= 1 {
		v, _ := strconv.ParseFloat(f[0], 64)
		l1 = round1(v)
	}
	if len(f) >= 2 {
		v, _ := strconv.ParseFloat(f[1], 64)
		l5 = round1(v)
	}
	if len(f) >= 3 {
		v, _ := strconv.ParseFloat(f[2], 64)
		l15 = round1(v)
	}
	return l1, l5, l15
}

func round1(f float64) float64 {
	if f < 0 {
		return 0
	}
	return float64(int(f*10+0.5)) / 10
}

func memRSSMB() float64 {
	b, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return 0
	}
	f := strings.Fields(string(b))
	if len(f) < 2 {
		return 0
	}
	pages, _ := strconv.ParseInt(f[1], 10, 64)
	return round1(float64(pages) * float64(os.Getpagesize()) / (1 << 20))
}

func openSockets() int {
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range ents {
		l, err := os.Readlink(filepath.Join("/proc/self/fd", e.Name()))
		if err == nil && strings.HasPrefix(l, "socket:") {
			n++
		}
	}
	return n
}

func (s *Server) collectSystemMetrics() map[string]any {
	var total int64
	if s.rt.Log() != nil {
		total, _, _ = s.rt.Log().Stats()
	}
	qpsMu <- struct{}{}
	now := time.Now()
	prev := lastQPS
	lastQPS = qpsSample{at: now, total: total}
	var qps float64
	if !prev.at.IsZero() {
		if dt := now.Sub(prev.at).Seconds(); dt > 0.2 {
			qps = round1(float64(total-prev.total) / dt)
		}
	}
	<-qpsMu

	var qps5s float64
	if ac := s.analyticsCollector(); ac != nil {
		qps5s = ac.Snapshot(false).QPS5s
	}
	diskDir := ""
	if cfg := s.rt.Config(); cfg != nil {
		diskDir = cfg.Audit.Dir
	}
	freeMB := diskFreeMB(diskDir)
	if freeMB == 0 {
		freeMB = diskFreeMB("/")
	}
	memTotal, memUsed, memPct := hostMemInfo()
	l1, l5, l15 := loadAvgAll()
	host, _ := os.Hostname()
	return map[string]any{
		"cpu_pct":      cpuPercent(),
		"mem_rss_mb":   memRSSMB(),
		"mem_total_mb": memTotal,
		"mem_used_mb":  memUsed,
		"mem_used_pct": memPct,
		"goroutines":   runtime.NumGoroutine(),
		"uptime_s":     int64(time.Since(startedAt).Seconds()),
		"qps_1m":       qps,
		"qps_5s":       qps5s,
		"open_conns":   openSockets(),
		"load1":        l1,
		"load5":        l5,
		"load15":       l15,
		"disk_free_mb": freeMB,
		"num_cpu":      runtime.NumCPU(),
		"hostname":     host,
		"os":           runtime.GOOS,
		"arch":         runtime.GOARCH,
		"go_version":   runtime.Version(),
		"version":        config.Version,
		"sampled_at":     time.Now().UTC().Format(time.RFC3339),
		"console_shield": s.shield.Snapshot(),
	}
}

func (s *Server) handleSystem(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodGet) {
		return
	}
	writeJSON(w, s.collectSystemMetrics())
}

// v1SystemMetrics handles GET /api/v1/system/metrics (unified v1 auth: Basic + Bearer Token).
func (s *Server) v1SystemMetrics(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, "GET") {
		return
	}
	v1JSON(w, 200, "ok", s.collectSystemMetrics())
}

// ---------- 站点 ----------

func validSiteID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, c := range id {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

func siteIndex(cfg *config.Config, id string) int {
	for i := range cfg.Sites {
		if cfg.Sites[i].ID == id {
			return i
		}
	}
	return -1
}

// checkSites enforces the cross-site invariants the config loader relies on.
func checkSites(cfg *config.Config) error {
	seen := map[string]bool{}
	domains := map[string]string{}
	for _, s := range cfg.Sites {
		if !validSiteID(s.ID) {
			return fmt.Errorf("站点 id 只允许字母数字下划线点横线，长度 1-64")
		}
		if seen[s.ID] {
			return fmt.Errorf("站点 id 重复: %s", s.ID)
		}
		seen[s.ID] = true
		u := strings.ToLower(strings.TrimSpace(s.Upstream))
		if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
			return fmt.Errorf("站点 %s 的 upstream 必须是以 http:// 或 https:// 开头", s.ID)
		}
		for _, d := range s.Domains {
			d = strings.ToLower(strings.TrimSpace(d))
			if d == "" {
				continue
			}
			if prev, ok := domains[d]; ok && prev != s.ID {
				return fmt.Errorf("域名 %s 同时出现在站点 %s 和 %s", d, prev, s.ID)
			}
			domains[d] = s.ID
		}
	}
	return nil
}

func (s *Server) handleSiteOne(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/sites/")
	if rest == "" {
		http.Redirect(w, r, "/api/sites", http.StatusTemporaryRedirect)
		return
	}
	id := rest
	toggle := false
	if strings.HasSuffix(rest, "/toggle") {
		id = strings.TrimSuffix(rest, "/toggle")
		toggle = true
	}
	if !validSiteID(id) {
		s.fail(w, "站点 id 非法", http.StatusBadRequest)
		return
	}

	if toggle {
		if !allowMethod(w, r, http.MethodPost) {
			return
		}
		var body struct {
			Field string `json:"field"`
			Value *bool  `json:"value"`
		}
		if !decodeJSON(w, r, &body) {
			return
		}
		if body.Value == nil {
			s.fail(w, "value 必填", http.StatusBadRequest)
			return
		}
		err := s.mutate(func(c *config.Config) error {
			i := siteIndex(c, id)
			if i < 0 {
				return errNotFound
			}
			switch body.Field {
			case "dynamic":
				c.Sites[i].Dynamic = *body.Value
			case "link_crypt":
				c.Sites[i].LinkCrypt = *body.Value
			case "tamper":
				c.Sites[i].Tamper = *body.Value
			case "cc":
				c.Sites[i].CC.Enabled = *body.Value
			case "cc_challenge":
				c.Sites[i].CC.Challenge = *body.Value
			case "cc_bot_verify":
				c.Sites[i].CC.BotVerify = *body.Value
			default:
				return fmt.Errorf("不支持的字段: %s", body.Field)
			}
			return nil
		})
		s.replyErr(w, err, map[string]any{"status": "saved", "field": body.Field, "value": *body.Value})
		return
	}

	switch r.Method {
	case http.MethodGet, http.MethodHead:
		i := siteIndex(s.rt.Config(), id)
		if i < 0 {
			s.fail(w, "站点不存在", http.StatusNotFound)
			return
		}
		writeJSON(w, s.rt.Config().Sites[i])
	case http.MethodPut:
		var in config.Site
		if !decodeJSON(w, r, &in) {
			return
		}
		in.ID = id
		err := s.mutate(func(c *config.Config) error {
			i := siteIndex(c, id)
			if i < 0 {
				return errNotFound
			}
			// Legacy editors omit tenant_id; preserve ownership on replacement.
			if in.TenantID == "" {
				in.TenantID = c.Sites[i].TenantID
			}
			c.Sites[i] = in
			return checkSites(c)
		})
		s.replyErr(w, err, map[string]string{"status": "saved"})
	case http.MethodDelete:
		var err error
		s.mutate(func(c *config.Config) error {
			if len(c.Sites) <= 1 {
				err = fmt.Errorf("至少要保留一个站点")
				return err
			}
			i := siteIndex(c, id)
			if i < 0 {
				err = errNotFound
				return err
			}
			c.Sites = append(c.Sites[:i], c.Sites[i+1:]...)
			return nil
		})
		if err == errNotFound {
			s.fail(w, "站点不存在", http.StatusNotFound)
			return
		}
		if err != nil {
			s.fail(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, map[string]string{"status": "deleted"})
	default:
		methodNotAllowed(w, http.MethodGet, http.MethodPut, http.MethodDelete)
	}
}

var errNotFound = fmt.Errorf("not found")

func (s *Server) replyErr(w http.ResponseWriter, err error, ok any) {
	switch {
	case err == nil:
		writeJSON(w, ok)
	case err == errNotFound:
		s.fail(w, "对象不存在", http.StatusNotFound)
	default:
		s.fail(w, err.Error(), http.StatusBadRequest)
	}
}

func (s *Server) handleSiteCreate(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodPost) {
		return
	}
	var in config.Site
	if !decodeJSON(w, r, &in) {
		return
	}
	if !validSiteID(in.ID) {
		s.fail(w, "站点 id 只允许字母数字下划线点横线，长度 1-64", http.StatusBadRequest)
		return
	}
	if siteIndex(s.rt.Config(), in.ID) >= 0 {
		s.fail(w, "站点 id 已存在", http.StatusConflict)
		return
	}
	err := s.mutate(func(c *config.Config) error {
		c.Sites = append(c.Sites, in)
		return checkSites(c)
	})
	s.replyErr(w, err, map[string]any{"status": "created", "id": in.ID})
}

// ---------- 黑白名单 ----------

func validCIDROrIP(s string) bool {
	if _, err := netip.ParseAddr(s); err == nil {
		return true
	}
	_, err := netip.ParsePrefix(s)
	return err == nil
}

func checkACL(a config.ACL) error {
	for _, ip := range a.IPBlacklist {
		if !validCIDROrIP(strings.TrimSpace(ip)) {
			return fmt.Errorf("ip_blacklist 条目非法: %s", ip)
		}
	}
	for _, ip := range a.IPWhitelist {
		if !validCIDROrIP(strings.TrimSpace(ip)) {
			return fmt.Errorf("ip_whitelist 条目非法: %s", ip)
		}
	}
	for _, ua := range a.UABlacklist {
		if strings.TrimSpace(ua) == "" {
			return fmt.Errorf("ua_blacklist 不允许空条目")
		}
	}
	for _, m := range a.MethodDeny {
		m = strings.TrimSpace(m)
		if len(m) < 3 || len(m) > 16 {
			return fmt.Errorf("method_deny 条目长度必须是 3-16: %s", m)
		}
		if m != strings.ToUpper(m) {
			return fmt.Errorf("method_deny 条目必须大写: %s", m)
		}
	}
	return nil
}

func (s *Server) handleACL(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		writeJSON(w, map[string]any{"acl": s.rt.Config().ACL})
	case http.MethodPut:
		var body struct {
			ACL config.ACL `json:"acl"`
		}
		if !decodeJSON(w, r, &body) {
			return
		}
		if err := checkACL(body.ACL); err != nil {
			s.fail(w, err.Error(), http.StatusBadRequest)
			return
		}
		err := s.mutate(func(c *config.Config) error {
			c.ACL = body.ACL
			return nil
		})
		s.replyErr(w, err, map[string]string{"status": "saved"})
	default:
		methodNotAllowed(w, http.MethodGet, http.MethodPut)
	}
}

// ---------- CC / 人机验证 ----------

func (s *Server) handleCC(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		cfg := s.rt.Config()
		sites := make([]map[string]any, 0, len(cfg.Sites))
		for _, st := range cfg.Sites {
			sites = append(sites, map[string]any{"id": st.ID, "cc": st.CC})
		}
		resp := map[string]any{"global": cfg.CC, "sites": sites}
		if ccRT, ok := s.rt.(interface{ CCDetailedStats(string) cc.CCStats }); ok {
			resp["stats"] = ccRT.CCDetailedStats("")
		}
		writeJSON(w, resp)
	case http.MethodPut:
		var body struct {
			Scope  string    `json:"scope"`
			SiteID string    `json:"site_id"`
			CC     config.CC `json:"cc"`
		}
		if !decodeJSON(w, r, &body) {
			return
		}
		if body.CC.RPS < 0 || body.CC.Burst < 0 || body.CC.WindowSec < 0 ||
			body.CC.AutoBanSec < 0 || body.CC.MaxBanSec < 0 || body.CC.ChallengeTTL < 0 ||
			body.CC.AutoUnderAttackRPS < 0 || body.CC.MaxConnsPerIP < 0 ||
			body.CC.ErrorFloodThreshold < 0 || body.CC.HotURIRPS < 0 || body.CC.SubnetRPS < 0 {
			s.fail(w, "CC 参数不能为负", http.StatusBadRequest)
			return
		}
		err := s.mutate(func(c *config.Config) error {
			switch body.Scope {
			case "global", "":
				c.CC = body.CC
			case "site":
				i := siteIndex(c, body.SiteID)
				if i < 0 {
					return errNotFound
				}
				c.Sites[i].CC = body.CC
			default:
				return fmt.Errorf("scope 只能是 global 或 site")
			}
			return nil
		})
		s.replyErr(w, err, map[string]string{"status": "saved"})
	default:
		methodNotAllowed(w, http.MethodGet, http.MethodPut)
	}
}

func (s *Server) handleCCUnderAttack(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodPost) {
		return
	}
	var body struct {
		Scope   string `json:"scope"`
		SiteID  string `json:"site_id"`
		Enabled bool   `json:"enabled"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	err := s.mutate(func(c *config.Config) error {
		switch body.Scope {
		case "global", "":
			c.CC.UnderAttack = body.Enabled
			if body.Enabled {
				c.CC.Enabled = true
				c.CC.Challenge = true
			}
		case "site":
			i := siteIndex(c, body.SiteID)
			if i < 0 {
				return errNotFound
			}
			c.Sites[i].CC.UnderAttack = body.Enabled
			if body.Enabled {
				c.Sites[i].CC.Enabled = true
				c.Sites[i].CC.Challenge = true
			}
		default:
			return fmt.Errorf("scope 只能是 global 或 site")
		}
		return nil
	})
	if err == nil {
		if ccRT, ok := s.rt.(interface{ SetCCUnderAttack(string, bool) bool }); ok {
			target := ""
			if body.Scope == "site" {
				target = body.SiteID
			}
			ccRT.SetCCUnderAttack(target, body.Enabled)
		}
	}
	s.replyErr(w, err, map[string]any{"status": "updated", "under_attack": body.Enabled})
}

func (s *Server) handleCCBans(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodGet) {
		return
	}
	bans := s.rt.CCBans()
	rows := make([]map[string]any, 0, len(bans))
	for _, b := range bans {
		rows = append(rows, map[string]any{
			"ip": b.IP, "until": b.Until.Format(time.RFC3339), "site": "*",
			"reason": b.Reason, "offenses": b.Offenses,
		})
	}
	writeJSON(w, map[string]any{"bans": rows})
}

func (s *Server) handleCCBan(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodPost) {
		return
	}
	var body struct {
		IP      string `json:"ip"`
		Seconds int    `json:"seconds"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	if _, err := netip.ParseAddr(strings.TrimSpace(body.IP)); err != nil {
		s.fail(w, "ip 非法", http.StatusBadRequest)
		return
	}
	if body.Seconds <= 0 {
		body.Seconds = 600
	}
	if body.Seconds > 86400*365 {
		s.fail(w, "封禁时长上限 365 天", http.StatusBadRequest)
		return
	}
	if err := s.rt.BanIP(body.IP, body.Seconds); err != nil {
		s.fail(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, map[string]any{"status": "banned", "ip": body.IP, "seconds": body.Seconds})
}

func (s *Server) handleCCUnban(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodPost) {
		return
	}
	var body struct {
		IP string `json:"ip"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	if !s.rt.Unban(strings.TrimSpace(body.IP)) {
		s.fail(w, "该 IP 不在封禁表", http.StatusNotFound)
		return
	}
	writeJSON(w, map[string]string{"status": "unbanned"})
}

// ---------- 防护开关与引擎阈值 ----------

func defenseBody(cfg *config.Config) map[string]any {
	return map[string]any{
		"mode": string(cfg.Mode),
		"rules": map[string]any{
			"semantic":                    cfg.Rules.Semantic,
			"audit_only":                  cfg.Rules.AuditOnly,
			"paranoia":                    cfg.Rules.Paranoia,
			"inbound_threshold":           cfg.Rules.InboundThreshold,
			"outbound_threshold":          cfg.Rules.OutboundThreshold,
			"body_limit":                  cfg.Rules.BodyLimit,
			"max_body_scan":               cfg.Rules.MaxBodyScan,
			"outbound_semantic_min_score": cfg.Rules.OutboundSemanticMinScore,
		},
	}
}

func (s *Server) handleDefense(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		writeJSON(w, defenseBody(s.rt.Config()))
	case http.MethodPut:
		var body struct {
			Mode  string `json:"mode"`
			Rules struct {
				Semantic                 *bool `json:"semantic"`
				AuditOnly                *bool `json:"audit_only"`
				Paranoia                 *int  `json:"paranoia"`
				InboundThreshold         *int  `json:"inbound_threshold"`
				OutboundThreshold        *int  `json:"outbound_threshold"`
				BodyLimit                *int  `json:"body_limit"`
				MaxBodyScan              *int  `json:"max_body_scan"`
				OutboundSemanticMinScore *int  `json:"outbound_semantic_min_score"`
			} `json:"rules"`
		}
		if !decodeJSON(w, r, &body) {
			return
		}
		err := s.mutate(func(c *config.Config) error {
			if body.Mode != "" {
				switch config.Mode(strings.ToLower(body.Mode)) {
				case "block", "monitor", "off":
					c.Mode = config.Mode(strings.ToLower(body.Mode))
				default:
					return fmt.Errorf("mode 只能是 block/monitor/off")
				}
			}
			set := func(p *bool, dst *bool) {
				if p != nil {
					*dst = *p
				}
			}
			set(body.Rules.Semantic, &c.Rules.Semantic)
			set(body.Rules.AuditOnly, &c.Rules.AuditOnly)
			if body.Rules.Paranoia != nil {
				if *body.Rules.Paranoia < 1 || *body.Rules.Paranoia > 4 {
					return fmt.Errorf("paranoia 必须在 1-4 之间")
				}
				c.Rules.Paranoia = *body.Rules.Paranoia
			}
			if body.Rules.InboundThreshold != nil {
				if *body.Rules.InboundThreshold < 0 || *body.Rules.InboundThreshold > 1000 {
					return fmt.Errorf("inbound_threshold 必须在 0-1000 之间")
				}
				c.Rules.InboundThreshold = *body.Rules.InboundThreshold
			}
			if body.Rules.OutboundThreshold != nil {
				if *body.Rules.OutboundThreshold < 0 || *body.Rules.OutboundThreshold > 1000 {
					return fmt.Errorf("outbound_threshold 必须在 0-1000 之间")
				}
				c.Rules.OutboundThreshold = *body.Rules.OutboundThreshold
			}
			if body.Rules.BodyLimit != nil {
				if *body.Rules.BodyLimit < 1024 {
					return fmt.Errorf("body_limit 至少 1024 字节")
				}
				c.Rules.BodyLimit = *body.Rules.BodyLimit
			}
			if body.Rules.MaxBodyScan != nil {
				if *body.Rules.MaxBodyScan < 0 {
					return fmt.Errorf("max_body_scan 不能为负")
				}
				c.Rules.MaxBodyScan = *body.Rules.MaxBodyScan
			}
			if body.Rules.OutboundSemanticMinScore != nil {
				if *body.Rules.OutboundSemanticMinScore < 0 || *body.Rules.OutboundSemanticMinScore > 100 {
					return fmt.Errorf("outbound_semantic_min_score 必须在 0-100 之间")
				}
				c.Rules.OutboundSemanticMinScore = *body.Rules.OutboundSemanticMinScore
			}
			return nil
		})
		s.replyErr(w, err, map[string]string{"status": "saved"})
	default:
		methodNotAllowed(w, http.MethodGet, http.MethodPut)
	}
}

// ---------- 规则明细与编辑 ----------

func (s *Server) handleRuleItems(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodGet) {
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 5000 {
		limit = 500
	}
	writeJSON(w, s.rt.Engine().Items(q.Get("q"), q.Get("file"), limit))
}

func (s *Server) setRuleDisabled(w http.ResponseWriter, r *http.Request, disable bool) {
	if !allowMethod(w, r, http.MethodPost) {
		return
	}
	var body struct {
		ID string `json:"id"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	target := strings.TrimSpace(body.ID)
	if target == "" {
		s.fail(w, "id 必填", http.StatusBadRequest)
		return
	}
	err := s.mutate(func(c *config.Config) error {
		set := map[string]bool{}
		for _, x := range c.Rules.Disabled {
			set[x] = true
		}
		if disable {
			set[target] = true
		} else {
			delete(set, target)
		}
		out := make([]string, 0, len(set))
		for x := range set {
			out = append(out, x)
		}
		sort.Strings(out)
		c.Rules.Disabled = out
		return nil
	})
	if err != nil {
		s.replyErr(w, err, nil)
		return
	}
	s.rt.Engine().SetDisabled(s.rt.Config().Rules.Disabled)
	status := "enabled"
	if disable {
		status = "disabled"
	}
	writeJSON(w, map[string]string{"status": status, "id": target})
}

func (s *Server) handleRuleDisable(w http.ResponseWriter, r *http.Request) {
	s.setRuleDisabled(w, r, true)
}

func (s *Server) handleRuleEnable(w http.ResponseWriter, r *http.Request) {
	s.setRuleDisabled(w, r, false)
}

func (s *Server) handleRuleValidate(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodPost) {
		return
	}
	var body struct {
		Text string `json:"text"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	if len(body.Text) > maxRuleFileBytes {
		s.fail(w, "规则文本超过 8 MiB", http.StatusRequestEntityTooLarge)
		return
	}
	parsed, errs := rules.ParseFile("inline.conf", body.Text)
	msgs := make([]string, 0, len(errs))
	for _, e := range errs {
		msgs = append(msgs, e.Error())
	}
	// 只许在 rules/ 目录内操作是 /api/rules/file 的约束；语法校验自身不落盘。
	writeJSON(w, map[string]any{"ok": len(msgs) == 0, "rules": len(parsed), "errors": msgs})
}

func (s *Server) rulesDir() string {
	cfg := s.rt.Config()
	if len(cfg.Rules.Files) > 0 {
		return filepath.Dir(cfg.Rules.Files[0])
	}
	return ""
}

func (s *Server) handleRuleFiles(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodGet) {
		return
	}
	type row struct {
		Path     string `json:"path"`
		Name     string `json:"name"`
		Size     int64  `json:"size"`
		ModTime  string `json:"mod_time"`
		Embedded bool   `json:"embedded"`
	}
	out := []row{}
	for _, p := range s.rt.Engine().Files() {
		st, err := os.Stat(p)
		if err != nil {
			// 内置规则的名字是编译进二进制的资源名，不是磁盘路径。
			out = append(out, row{Path: p, Name: filepath.Base(p), Embedded: true})
			continue
		}
		out = append(out, row{Path: p, Name: filepath.Base(p), Size: st.Size(), ModTime: st.ModTime().Format(time.RFC3339)})
	}
	writeJSON(w, out)
}

// safeRulePath keeps writes inside the configured rules directory.
func (s *Server) safeRulePath(p string) (string, error) {
	dir := s.rulesDir()
	if dir == "" {
		return "", fmt.Errorf("未配置规则目录（rules.files 为空）")
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", fmt.Errorf("路径非法")
	}
	base, err := filepath.Abs(dir)
	if err != nil {
		return "", fmt.Errorf("规则目录非法")
	}
	rel, err := filepath.Rel(base, abs)
	if err != nil || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		return "", fmt.Errorf("只允许写 rules 目录内的文件")
	}
	if !strings.HasSuffix(abs, ".conf") {
		return "", fmt.Errorf("只允许写 .conf 文件")
	}
	return abs, nil
}

func (s *Server) handleRuleFile(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodPut) {
		return
	}
	var body struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	if len(body.Content) > maxRuleFileBytes {
		s.fail(w, "规则文件超过 8 MiB", http.StatusRequestEntityTooLarge)
		return
	}
	s.configMu.Lock()
	defer s.configMu.Unlock()
	abs, err := s.safeRulePath(body.Path)
	if err != nil {
		s.fail(w, err.Error(), http.StatusBadRequest)
		return
	}
	if _, errs := rules.ParseFile(abs, body.Content); len(errs) > 0 {
		msgs := make([]string, 0, len(errs))
		for _, e := range errs {
			msgs = append(msgs, e.Error())
		}
		writeJSONCode(w, http.StatusBadRequest, map[string]any{"status": "invalid", "errors": msgs})
		return
	}
	candidate, err := s.prepareRuleReload(abs, body.Content)
	if err != nil {
		log.Printf("[admin] 规则候选校验失败，保留旧规则: %v", err)
		s.fail(w, "规则集不可用，原文件及生效规则未改变", http.StatusServiceUnavailable)
		return
	}
	if err := v1AtomicRuleFile(abs, []byte(body.Content)); err != nil {
		s.fail(w, "写入失败", http.StatusInternalServerError)
		return
	}
	// No fallible work remains after the atomic file replacement. Publish the
	// already compiled bytes, rather than re-reading mutable files from disk.
	s.rt.Engine().Replace(candidate)
	writeJSON(w, map[string]any{"status": "saved", "rules": s.rt.Engine().Stats().Rules})
}

func writeJSONCode(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// reloadRulesFromDisk preserves the entire active snapshot on any source or
// compilation error. configMu also serializes this with console rule edits.
func (s *Server) reloadRulesFromDisk() error {
	s.configMu.Lock()
	defer s.configMu.Unlock()
	candidate, err := s.prepareRuleReload("", "")
	if err != nil {
		return err
	}
	s.rt.Engine().Replace(candidate)
	st := s.rt.Engine().Stats()
	log.Printf("[admin] 重新加载规则：文件 %d 个 -> 规则 %d 条 / 链式 %d 条", len(st.Files), st.Rules, st.Chained)
	return nil
}

// ---------- 审计 ----------

// handleAuditStats reports the counters the dashboard needs in one round trip:
// lifetime totals, plus aggregates over the newest N in-memory events (window).
// Aggregating in the handler keeps the console from paging thousands of events
// just to draw four charts.
func (s *Server) handleAuditStats(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodGet) {
		return
	}
	window := 500
	if v := r.URL.Query().Get("window"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			window = n
		}
	}
	if window > 5000 {
		window = 5000
	}

	log := s.rt.Log()
	total, blocked, passed := log.Stats()
	events := log.Query(audit.Filter{}, window)

	byAction := map[string]int{}
	byType := map[string]int{}
	byIP := map[string]int{}
	byRule := map[string]int{}
	byCountry := map[string]int{}
	byStatus := map[string]int{}
	for _, ev := range events {
		if ev.Action != "" {
			byAction[ev.Action]++
		}
		for _, t := range ev.Types {
			byType[t]++
		}
		if ev.ClientIP != "" {
			byIP[ev.ClientIP]++
		}
		if ev.RuleID != "" {
			byRule[ev.RuleID]++
		}
		if ev.Country != "" {
			byCountry[ev.Country]++
		}
		byStatus[strconv.Itoa(ev.Status)]++
	}

	writeJSON(w, map[string]any{
		"files":     log.Files(),
		"total":     total,
		"blocked":   blocked,
		"passed":    passed,
		"dropped":   log.Dropped(),
		"window":    len(events),
		"by_action": byAction,
		"by_type":   byType,
		"by_status": byStatus,
		"top_ip":    topN(byIP, 10),
		"top_rule":  topN(byRule, 10),
		// geo_distribution: 审计事件自带 country 字段（geoip 开启时才有值），
		// 这里直接按国家聚合，前端不必再拉全量事件自己数。
		"geo_distribution": topN(byCountry, 20),
	})
}

// topN flattens a counter map into a descending [{name,count}] slice.
func topN(m map[string]int, n int) []map[string]any {
	type kv struct {
		name  string
		count int
	}
	list := make([]kv, 0, len(m))
	for k, v := range m {
		list = append(list, kv{k, v})
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].count != list[j].count {
			return list[i].count > list[j].count
		}
		return list[i].name < list[j].name
	})
	if n > 0 && len(list) > n {
		list = list[:n]
	}
	out := make([]map[string]any, 0, len(list))
	for _, e := range list {
		out = append(out, map[string]any{"name": e.name, "count": e.count})
	}
	return out
}

func parseTimeParam(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t
	}
	if t, err := time.Parse("2006-01-02", s); err == nil {
		return t
	}
	return time.Time{}
}

// handleAuditExport 是 /api/audit/export 的方法分派：旧 GET（jsonl/csv 文件流）
// 保持原样，POST 是 §12.1 新增的防护报告 / 导出任务入口。
func (s *Server) handleAuditExport(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		s.handleAuditExportPost(w, r)
		return
	}
	if !allowMethod(w, r, http.MethodGet) {
		return
	}
	q := r.URL.Query()
	format := q.Get("format")
	if format == "" {
		format = "jsonl"
	}
	if format != "jsonl" && format != "csv" {
		s.fail(w, "format 只能是 jsonl 或 csv", http.StatusBadRequest)
		return
	}
	ext := "jsonl"
	ct := "application/x-ndjson; charset=utf-8"
	if format == "csv" {
		ext = "csv"
		ct = "text/csv; charset=utf-8"
	}
	name := fmt.Sprintf("fbiwaf-audit-%s.%s", time.Now().Format("20060102-150405"), ext)
	h := w.Header()
	h.Set("Content-Type", ct)
	h.Set("Content-Disposition", `attachment; filename="`+name+`"`)
	_, _ = s.rt.Log().Export(w, format, audit.Filter{
		Site:   q.Get("site"),
		Action: q.Get("action"),
		IP:     q.Get("ip"),
		Query:  q.Get("q"),
		// score_only=1 keeps only score-attributed blocks, 0 only rule-attributed,
		// empty keeps both (so an auditor can filter either side explicitly).
		ScoreOnly: parseBoolParam(q.Get("score_only")),
		Since:     parseTimeParam(q.Get("since")),
		Until:     parseTimeParam(q.Get("until")),
	}, 1000000)
}

// handleAuditExportPost 实现 §12.1 的 POST /api/audit/export。
//
// 请求：application/json，≤ 1 MiB；format 必填且无默认（jsonl|csv|pdf），
// from/to 必填 RFC3339，to 必须晚于 from；site 可选但必须存在；lang 可选
// zh|en（默认 zh，pdf 以外也校验取值）。鉴权、403、429 都由 s.auth 处理。
func (s *Server) handleAuditExportPost(w http.ResponseWriter, r *http.Request) {
	// harden 只对 ContentLength>0 的请求检查 JSON Content-Type；POST 这里
	// 再兜一层（含 chunked 请求），契约：有请求体而 Content-Type 不是 JSON → 415。
	if r.ContentLength != 0 {
		mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mt != "application/json" {
			http.Error(w, "Content-Type 必须是 application/json", http.StatusUnsupportedMediaType)
			return
		}
	}
	// harden 已把 r.Body 包成 1 MiB 的 MaxBytesReader：先整体读完并检查大小，
	// 这样 >1 MiB 的坏 JSON 也稳定得到 413，而不是解码到一半报 400。
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			http.Error(w, "请求体超过 1 MiB", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "读取请求体失败", http.StatusBadRequest)
		return
	}
	var req struct {
		Format string `json:"format"`
		From   string `json:"from"`
		To     string `json:"to"`
		Site   string `json:"site"`
		Lang   string `json:"lang"`
	}
	if len(bytes.TrimSpace(raw)) > 0 {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(raw, &fields); err != nil {
			http.Error(w, "请求体不是合法 JSON", http.StatusBadRequest)
			return
		}
		for name := range fields {
			switch name {
			case "format", "from", "to", "site", "lang":
			default:
				http.Error(w, "请求体包含未知字段", http.StatusBadRequest)
				return
			}
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			http.Error(w, "请求体不是合法 JSON", http.StatusBadRequest)
			return
		}
	}
	// format 必填、无默认：POST 缺 format 是 400，不能沿用 GET 的 jsonl 缺省。
	switch req.Format {
	case "jsonl", "csv", "pdf":
	case "":
		http.Error(w, "缺少 format：必须是 jsonl、csv 或 pdf", http.StatusBadRequest)
		return
	default:
		http.Error(w, "format 必须是 jsonl、csv 或 pdf", http.StatusBadRequest)
		return
	}
	if req.From == "" {
		http.Error(w, "缺少 from：必须是 RFC3339 时间", http.StatusBadRequest)
		return
	}
	if req.To == "" {
		http.Error(w, "缺少 to：必须是 RFC3339 时间", http.StatusBadRequest)
		return
	}
	from, err := time.Parse(time.RFC3339, req.From)
	if err != nil {
		http.Error(w, "from 必须是 RFC3339 时间", http.StatusBadRequest)
		return
	}
	to, err := time.Parse(time.RFC3339, req.To)
	if err != nil {
		http.Error(w, "to 必须是 RFC3339 时间", http.StatusBadRequest)
		return
	}
	lang := req.Lang
	if lang == "" {
		lang = "zh"
	}
	if lang != "zh" && lang != "en" {
		http.Error(w, "lang 只能是 zh 或 en", http.StatusBadRequest)
		return
	}
	if !to.After(from) {
		http.Error(w, "to 必须晚于 from", http.StatusUnprocessableEntity)
		return
	}
	if req.Site != "" {
		known := false
		if cfg := s.rt.Config(); cfg != nil {
			for _, st := range cfg.Sites {
				if st.ID == req.Site {
					known = true
					break
				}
			}
		}
		if !known {
			http.Error(w, "站点不存在："+req.Site, http.StatusUnprocessableEntity)
			return
		}
	}

	if req.Format == "pdf" {
		var buf bytes.Buffer
		if _, err := s.rt.Log().Export(&buf, "pdf", audit.Filter{
			Site: req.Site, Since: from, Until: to, Lang: lang,
		}, 1000000); err != nil {
			http.Error(w, "生成防护报告失败", http.StatusInternalServerError)
			return
		}
		h := w.Header()
		h.Set("Content-Type", "application/pdf")
		h.Set("Content-Disposition", fmt.Sprintf(`attachment; filename="fbiwaf-report-%s-%s.pdf"`,
			from.Format("2006-01-02"), to.Format("2006-01-02")))
		h.Set("Content-Length", strconv.Itoa(buf.Len()))
		_, _ = w.Write(buf.Bytes())
		return
	}

	// jsonl / csv：只回 {job_id,url}。url 是同一路径下的旧 GET 下载地址；
	// since/until 直接回填请求里的 from/to（RFC3339 可往返），site 有则带上。
	dl := "/api/audit/export?format=" + url.QueryEscape(req.Format) +
		"&since=" + url.QueryEscape(req.From) + "&until=" + url.QueryEscape(req.To)
	if req.Site != "" {
		dl += "&site=" + url.QueryEscape(req.Site)
	}
	// 与 writeJSON 同形的 JSON（缩进可省），但关掉 HTML 转义：url 里的 "&"
	// 在 json.Encoder 默认设置下会写成 \u0026，虽然解码等价，却和契约示例
	// 的明文查询串长得不一样。这里输出原样的 &（JSON 里合法）。
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(struct {
		JobID string `json:"job_id"`
		URL   string `json:"url"`
	}{JobID: s.nextExportJobID(), URL: dl})
}

// nextExportJobID 返回 exp-YYYYMMDD-NNNN 形式的导出任务 id；计数器每个自然日
// 从 0001 重新开始（§12.1 示例 exp-20261215-0001）。
func (s *Server) nextExportJobID() string {
	day := s.now().Format("20060102")
	s.jobMu.Lock()
	defer s.jobMu.Unlock()
	if s.jobDay != day {
		s.jobDay = day
		s.jobSeq = 0
	}
	s.jobSeq++
	return fmt.Sprintf("exp-%s-%04d", day, s.jobSeq)
}

// ---------- 账户 ----------

func (s *Server) handlePassword(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodPost) {
		return
	}
	var body struct {
		Old string `json:"old"`
		New string `json:"new"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	cur := s.rt.Config()
	if !VerifyPassword(cur.Admin.Password, body.Old) {
		s.fail(w, "旧密码错误", http.StatusBadRequest)
		return
	}
	if len(body.New) < 12 {
		s.fail(w, "新密码至少 12 位", http.StatusBadRequest)
		return
	}
	if weakPassword(body.New) != "" {
		s.fail(w, weakPassword(body.New), http.StatusBadRequest)
		return
	}
	hash, err := HashPassword(body.New, 12)
	if err != nil {
		s.fail(w, "密码哈希失败", http.StatusInternalServerError)
		return
	}
	if err := s.mutate(func(c *config.Config) error {
		c.Admin.Password = hash
		return nil
	}); err != nil {
		s.replyErr(w, err, nil)
		return
	}
	writeJSON(w, map[string]string{"status": "changed"})
}

// weakPassword returns a reason when the new password is obviously weak.
func weakPassword(p string) string {
	if len(p) < 12 {
		return "新密码至少 12 位"
	}
	low := strings.ToLower(p)
	for _, bad := range []string{"123456", "password", "admin", "qwerty", "111111", "abc123", "iloveyou"} {
		if strings.Contains(low, bad) {
			return "新密码包含常见弱口令片段"
		}
	}
	same := true
	for i := 1; i < len(p); i++ {
		if p[i] != p[0] {
			same = false
			break
		}
	}
	if same {
		return "新密码不能是单一重复字符"
	}
	return ""
}

// ---------- 订阅 ----------

func (s *Server) handleSubscribe(w http.ResponseWriter, r *http.Request) {
	cfg := s.rt.Config()
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		sources := make([]map[string]any, 0, len(cfg.Subscribe.Sources))
		for _, src := range cfg.Subscribe.Sources {
			sources = append(sources, map[string]any{
				"name": src.Name, "url": src.URL, "enabled": src.Enabled,
				"interval_sec": src.IntervalSec, "public_key_set": src.PublicKey != "",
			})
		}
		out := map[string]any{
			"enabled":    cfg.Subscribe.Enabled,
			"channel":    cfg.Subscribe.Channel,
			"auto_apply": cfg.Subscribe.AutoApply,
			"sources":    sources,
		}
		if s.up != nil {
			if st, err := s.up.Status(); err == nil {
				out["installed"] = map[string]any{
					"version":    st.Version,
					"applied_at": st.AppliedAt.Format(time.RFC3339),
					"items":      len(st.Files),
				}
				out["history"] = st.History
				out["candidate"] = subscriptionCandidateSummary(st.Candidate)
				out["last_error"] = st.LastError
				out["root"] = st.Root
			} else {
				out["last_error"] = err.Error()
			}
		}
		writeJSON(w, out)
	case http.MethodPut:
		var body struct {
			Enabled   bool                     `json:"enabled"`
			Channel   string                   `json:"channel"`
			AutoApply bool                     `json:"auto_apply"`
			Sources   []config.SubscribeSource `json:"sources"`
		}
		if !decodeJSON(w, r, &body) {
			return
		}
		for _, src := range body.Sources {
			if strings.TrimSpace(src.Name) == "" {
				s.fail(w, "订阅源 name 必填", http.StatusBadRequest)
				return
			}
			if src.URL == "" {
				s.fail(w, "订阅源 url 必填", http.StatusBadRequest)
				return
			}
		}
		err := s.mutate(func(c *config.Config) error {
			c.Subscribe.Enabled = body.Enabled
			if body.Channel != "" {
				if body.Channel != "stable" && body.Channel != "beta" {
					return fmt.Errorf("channel 只能是 stable 或 beta")
				}
				c.Subscribe.Channel = body.Channel
			}
			c.Subscribe.AutoApply = body.AutoApply
			c.Subscribe.Sources = body.Sources
			return nil
		})
		s.replyErr(w, err, map[string]string{"status": "saved"})
	default:
		methodNotAllowed(w, http.MethodGet, http.MethodPut)
	}
}

func (s *Server) needUpdater(w http.ResponseWriter) bool {
	if s.up == nil {
		s.fail(w, "订阅未启用或订阅根目录不可写；请先在配置里打开 subscribe.enabled 并设置 sources", http.StatusConflict)
		return false
	}
	return true
}

func (s *Server) handleSubCheck(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodPost) {
		return
	}
	if !s.needUpdater(w) {
		return
	}
	if !decodeJSON(w, r, nil) {
		return
	}
	res, err := s.up.Check(r.Context())
	if err != nil {
		s.fail(w, "检查失败: "+err.Error(), http.StatusBadGateway)
		return
	}
	writeJSON(w, map[string]any{"updated": res.Updated, "version": res.Version,
		"items": len(res.Files), "hot_reload": res.HotReload})
}

// subscriptionCandidateSummary is an explicit wire allowlist. Candidate also
// contains local paths and source metadata that must never be serialized here.
func subscriptionCandidateSummary(c *update.Candidate) any {
	if c == nil {
		return nil
	}
	return map[string]any{"version": c.Version, "digest": c.Digest,
		"staged_at": c.StagedAt.Format(time.RFC3339Nano), "files": c.Files}
}

func (s *Server) handleSubStage(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodPost) || !s.needUpdater(w) {
		return
	}
	if !decodeJSON(w, r, nil) {
		return
	}
	res, err := s.up.Stage(r.Context())
	if err != nil {
		s.subscriptionFailure(w, "暂存", res, err)
		return
	}
	status := "staged"
	if res.Candidate == nil {
		status = "up_to_date"
	}
	writeJSON(w, map[string]any{"status": status, "updated": res.Updated,
		"version": res.Version, "candidate": subscriptionCandidateSummary(res.Candidate)})
}

// decodeCandidateDigest rejects null, duplicate/case-folded/unknown keys and
// trailing documents rather than inheriting encoding/json's permissive struct
// field matching. The outer management middleware bounds the body to 1 MiB.
func decodeCandidateDigest(w http.ResponseWriter, r *http.Request) (string, bool) {
	b, err := io.ReadAll(r.Body)
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			http.Error(w, "请求体超过 1 MiB", http.StatusRequestEntityTooLarge)
		} else {
			http.Error(w, "读取请求体失败", http.StatusBadRequest)
		}
		return "", false
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	start, err := dec.Token()
	digest, count := "", 0
	valid := err == nil && start == json.Delim('{')
	for valid && dec.More() {
		key, keyErr := dec.Token()
		if keyErr != nil || key != "digest" || count != 0 {
			valid = false
			break
		}
		valid = dec.Decode(&digest) == nil
		count++
	}
	end, endErr := dec.Token()
	var extra any
	valid = valid && count == 1 && endErr == nil && end == json.Delim('}') && dec.Decode(&extra) == io.EOF && len(digest) == 64
	for _, ch := range digest {
		valid = valid && ((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))
	}
	if !valid {
		http.Error(w, "请求体必须是仅含 digest（64 位小写十六进制）的 JSON 对象", http.StatusBadRequest)
		return "", false
	}
	return digest, true
}

func (s *Server) handleSubApplyCandidate(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodPost) || !s.needUpdater(w) {
		return
	}
	digest, ok := decodeCandidateDigest(w, r)
	if !ok {
		return
	}
	res, err := s.up.ApplyCandidate(r.Context(), digest)
	if err != nil {
		s.subscriptionFailure(w, "应用候选", res, err)
		return
	}
	writeJSON(w, map[string]any{"status": "applied", "installed": true,
		"version": res.Version, "updated": res.Updated, "items": len(res.Files), "hot_reload": res.HotReload})
}

// A non-nil update Result still describes committed disk state when OnApplied
// fails. Do not report such a failure as though nothing has been installed.
func (s *Server) subscriptionFailure(w http.ResponseWriter, operation string, res *update.Result, err error) {
	conflict := errors.Is(err, update.ErrCandidateConflict) || errors.Is(err, update.ErrBusy) || errors.Is(err, update.ErrNotConfigured)
	class := "unavailable"
	if conflict {
		class = "conflict"
	}
	if res != nil && res.Candidate == nil && (res.Updated || res.UpToDate) {
		log.Printf("[admin] subscription operation=%s failure=post_commit", operation)
		writeJSONCode(w, http.StatusBadGateway, map[string]any{"status": "applied_with_error",
			"error":     operation + "后续处理失败；磁盘版本已安装，请检查重载状态",
			"installed": true, "version": res.Version, "updated": res.Updated,
			"items": len(res.Files), "hot_reload": res.HotReload})
		return
	}
	// Error causes can contain a credential-bearing source URL or local path.
	log.Printf("[admin] subscription operation=%s failure=%s", operation, class)
	if conflict {
		s.fail(w, operation+"冲突；请重新查看或暂存候选后重试", http.StatusConflict)
		return
	}
	s.fail(w, operation+"失败；请检查服务器日志", http.StatusBadGateway)
}

func (s *Server) handleSubApply(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodPost) {
		return
	}
	if !s.needUpdater(w) {
		return
	}
	if !decodeJSON(w, r, nil) {
		return
	}
	res, err := s.up.Update(r.Context())
	if err != nil {
		s.subscriptionFailure(w, "应用", res, err)
		return
	}
	writeJSON(w, map[string]any{"status": "applied", "version": res.Version,
		"rules": s.rt.Engine().Stats().Rules})
}

func (s *Server) handleSubRollback(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodPost) {
		return
	}
	if !s.needUpdater(w) {
		return
	}
	if !decodeJSON(w, r, nil) {
		return
	}
	res, err := s.up.Rollback(r.Context())
	if err != nil {
		s.fail(w, "回滚失败: "+err.Error(), http.StatusBadGateway)
		return
	}
	writeJSON(w, map[string]any{"status": "rolled_back", "version": res.Version})
}

// ---------- 自测 ----------

func (s *Server) handleSelfTest(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodPost) {
		return
	}
	if !decodeJSON(w, r, nil) {
		return
	}
	type one struct {
		Name     string `json:"name"`
		Expected string `json:"expected"`
		Got      any    `json:"got"`
		OK       bool   `json:"ok"`
	}
	cases := make([]one, 0, 8)

	st := s.rt.Engine().Stats()
	cases = append(cases, one{"规则加载", "rules>0 且无解析错误",
		map[string]any{"rules": st.Rules, "errors": st.Errors},
		st.Rules > 0 && len(st.Errors) == 0})

	cases = append(cases, one{"规则文件存在", "至少 1 个文件",
		len(st.Files), len(st.Files) > 0})

	sem := s.semanticProbe()
	cases = append(cases, one{"语义引擎", "XSS/SQLi 特征均命中",
		sem, sem["xss"] == true && sem["sqli"] == true})

	lim, ban, pass, tracked := s.rt.CCStats()
	cases = append(cases, one{"CC 统计可读", "四个计数均非负",
		map[string]any{"limited": lim, "banned": ban, "passed": pass, "tracked": tracked},
		lim >= 0 && ban >= 0 && pass >= 0 && tracked >= 0})

	bans := s.rt.CCBans()
	cases = append(cases, one{"封禁表可读", "可枚举（可为空）", len(bans), true})

	aclErr := checkACL(s.rt.Config().ACL)
	cases = append(cases, one{"ACL 合法", "无校验错误", fmt.Sprint(aclErr), aclErr == nil})

	cases = append(cases, one{"审计可写", "审计文件列表非空", len(s.rt.Log().Files()),
		len(s.rt.Log().Files()) > 0})

	up := map[string]any{"configured": s.up != nil}
	ok := true
	if s.up != nil {
		if stt, err := s.up.Status(); err == nil {
			up["current"] = stt.Version
			up["files"] = len(stt.Files)
			up["last_error"] = stt.LastError
		} else {
			up["error"] = err.Error()
			ok = false
		}
	}
	cases = append(cases, one{"订阅更新器", "可读取状态", up, ok})

	passed, failed := 0, 0
	for _, c := range cases {
		if c.OK {
			passed++
		} else {
			failed++
		}
	}
	writeJSON(w, map[string]any{"passed": passed, "failed": failed, "cases": cases})
}

// semanticProbe checks the semantic engine without touching the network.
func (s *Server) semanticProbe() map[string]any {
	out := map[string]any{}
	for _, p := range []struct{ key, text string }{
		{"xss", `<script>document.cookie</script>`},
		{"sqli", `1' OR '1'='1 UNION SELECT username,password FROM users`},
	} {
		out[p.key] = s.rt.Engine().ProbeSemantic(p.text) > 0
	}
	return out
}

// parseBoolParam turns an optional 1/0/true/false query value into a tri-state
// filter: nil means "not set". Anything unparsable is treated as not set.
func parseBoolParam(v string) *bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		b := true
		return &b
	case "0", "false", "no", "off":
		b := false
		return &b
	}
	return nil
}
