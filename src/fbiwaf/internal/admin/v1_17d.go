package admin

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
	"fbiwaf/internal/seclang"
)

// v1SiteGuards handles GET/PUT /api/v1/sites/{id}/guards.
func (s *Server) v1SiteGuards(w http.ResponseWriter, r *http.Request, siteID string) {
	if !v1Method(w, r, "GET", "PUT") {
		return
	}
	cfg := s.rt.Config()
	if cfg == nil {
		v1Error(w, 500, "config unavailable")
		return
	}
	idx := -1
	for i := range cfg.Sites {
		if cfg.Sites[i].ID == siteID {
			idx = i
			break
		}
	}
	if idx < 0 {
		v1Error(w, 404, "site not found")
		return
	}
	if r.Method == "GET" {
		g := config.DefaultSiteGuardsConfig()
		if cfg.Sites[idx].Guards != nil {
			g = *cfg.Sites[idx].Guards
		}
		v1JSON(w, 200, "ok", map[string]any{
			"site_id":   siteID,
			"hw_active": g.HWMode.Active(time.Now()),
			"guards":    g,
		})
		return
	}

	var in config.SiteGuardsConfig
	if !v1Decode(w, r, &in) {
		return
	}
	if err := in.Validate(); err != nil {
		v1Error(w, 400, err.Error())
		return
	}
	if err := s.mutate(func(c *config.Config) error {
		for i := range c.Sites {
			if c.Sites[i].ID == siteID {
				cp := in
				c.Sites[i].Guards = &cp
				return nil
			}
		}
		return fmt.Errorf("site %s not found", siteID)
	}); err != nil {
		v1Error(w, 400, err.Error())
		return
	}
	if s.rt.Log() != nil {
		s.rt.Log().Write(audit.Event{
			Kind:   "management",
			Action: "SITE_GUARDS_UPDATE",
			Msg:    fmt.Sprintf("site=%s redact_pii=%v block_code=%d", siteID, in.RedactPII, in.BlockStatusCode),
		})
	}
	v1JSON(w, 200, "站点高级防护配置已保存并热生效", map[string]any{"site_id": siteID, "guards": in})
}

// v1SiteHWMode handles POST /api/v1/sites/{id}/hw-mode (time-bounded read-only drill mode).
func (s *Server) v1SiteHWMode(w http.ResponseWriter, r *http.Request, siteID string) {
	if !v1Method(w, r, "POST") {
		return
	}
	var in struct {
		Enabled  bool   `json:"enabled"`
		TTLHours int    `json:"ttl_hours"`
		Reason   string `json:"reason"`
		Confirm  bool   `json:"confirm"`
	}
	if !v1Decode(w, r, &in) {
		return
	}
	if in.Enabled && !in.Confirm {
		v1Error(w, 400, "开启护网只读模式需要二次确认 (confirm=true)")
		return
	}
	if in.TTLHours <= 0 {
		in.TTLHours = 24
	}
	if in.TTLHours > 72 {
		in.TTLHours = 72
	}
	var hw config.HWReadOnlyConfig
	if in.Enabled {
		hw = config.HWReadOnlyConfig{
			Enabled:   true,
			ExpiresAt: time.Now().Add(time.Duration(in.TTLHours) * time.Hour).UTC().Format(time.RFC3339),
			Reason:    strings.TrimSpace(in.Reason),
		}
	}
	if err := s.mutate(func(c *config.Config) error {
		for i := range c.Sites {
			if c.Sites[i].ID == siteID {
				if c.Sites[i].Guards == nil {
					def := config.DefaultSiteGuardsConfig()
					c.Sites[i].Guards = &def
				}
				c.Sites[i].Guards.HWMode = hw
				return nil
			}
		}
		return fmt.Errorf("site %s not found", siteID)
	}); err != nil {
		v1Error(w, 404, err.Error())
		return
	}
	if s.rt.Log() != nil {
		s.rt.Log().Write(audit.Event{
			Kind:   "management",
			Action: "SITE_HW_MODE",
			Msg:    fmt.Sprintf("site=%s enabled=%v expires_at=%s", siteID, hw.Enabled, hw.ExpiresAt),
		})
	}
	v1JSON(w, 200, "ok", map[string]any{"site_id": siteID, "hw_mode": hw})
}

// v1SecLangAnalyze handles POST /api/v1/seclang/analyze (ModSecurity/Coraza L1/L2/L3 compatibility report).
func (s *Server) v1SecLangAnalyze(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, "POST") {
		return
	}
	var in struct {
		Content string `json:"content"`
	}
	if !v1Decode(w, r, &in) {
		return
	}
	if strings.TrimSpace(in.Content) == "" {
		v1Error(w, 400, "请提供待分析的 SecLang 规则内容")
		return
	}
	rep := seclang.AnalyzeSecLang(in.Content)
	v1JSON(w, 200, "ok", rep)
}

// v1SecLangExceptions handles GET/PUT /api/v1/seclang/exceptions (Paranoia Level 1-4 & TTL-bounded exclusions).
func (s *Server) v1SecLangExceptions(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, "GET", "PUT") {
		return
	}
	cfg := s.rt.Config()
	if cfg == nil {
		v1Error(w, 500, "config unavailable")
		return
	}
	if r.Method == "GET" {
		sc := config.SecLangConfig{ParanoiaLevel: 1}
		if cfg.SecLang != nil {
			sc = *cfg.SecLang
			if sc.ParanoiaLevel < 1 || sc.ParanoiaLevel > 4 {
				sc.ParanoiaLevel = 1
			}
		}
		if sc.Exceptions == nil {
			sc.Exceptions = []config.SecLangException{}
		}
		v1JSON(w, 200, "ok", sc)
		return
	}

	var in config.SecLangConfig
	if !v1Decode(w, r, &in) {
		return
	}
	if in.ParanoiaLevel < 1 || in.ParanoiaLevel > 4 {
		v1Error(w, 400, "paranoia_level 必须为 1 至 4 之间的整数")
		return
	}
	nowStr := time.Now().UTC().Format(time.RFC3339)
	for i := range in.Exceptions {
		ex := &in.Exceptions[i]
		if strings.TrimSpace(ex.Reason) == "" {
			v1Error(w, 400, "每条规则例外必须填写原因 (reason)")
			return
		}
		if strings.TrimSpace(ex.ExpiresAt) == "" {
			v1Error(w, 400, "每条规则例外必须设置到期时间 (expires_at)")
			return
		}
		if _, err := time.Parse(time.RFC3339, ex.ExpiresAt); err != nil {
			v1Error(w, 400, "无效的 expires_at 时间格式: "+err.Error())
			return
		}
		if ex.ID == "" {
			ex.ID = fmt.Sprintf("ex_%d", time.Now().UnixNano()+int64(i))
		}
		if ex.CreatedAt == "" {
			ex.CreatedAt = nowStr
		}
	}
	if err := s.mutate(func(c *config.Config) error {
		cp := in
		c.SecLang = &cp
		return nil
	}); err != nil {
		v1Error(w, 400, err.Error())
		return
	}
	if s.rt.Log() != nil {
		s.rt.Log().Write(audit.Event{
			Kind:   "management",
			Action: "SECLANG_CONFIG_UPDATE",
			Msg:    fmt.Sprintf("paranoia_level=%d exceptions=%d", in.ParanoiaLevel, len(in.Exceptions)),
		})
	}
	v1JSON(w, 200, "SecLang 兼容配置与例外库已保存", in)
}
