package site

import (
	"html"
	"net/http"
	"strings"
	"time"

	"fbiwaf/internal/acme"
	"fbiwaf/internal/analytics"
	"fbiwaf/internal/config"
	"fbiwaf/internal/customrules"
	"fbiwaf/internal/feedhub"
	"fbiwaf/internal/ipgroups"
	"fbiwaf/internal/semantic"
	"fbiwaf/internal/siteauth"
	"fbiwaf/internal/syslog"
	"fbiwaf/internal/tx"
)

// evaluateIPGroupsAndJA4 enforces 17C.10 IP groups (with blacklist/whitelist priority)
// and community malicious JA4 fingerprint intelligence (default observe, optional block).
// Returns (handled, whitelisted).
func (r *Runtime) evaluateIPGroupsAndJA4(w http.ResponseWriter, req *http.Request, s *Site, t *tx.Transaction, enforce bool, finish func(int, string)) (bool, bool) {
	r.mu.RLock()
	ipg := r.ipGroups
	r.mu.RUnlock()
	if ipg == nil {
		return false, false
	}

	if act, gid := ipg.EvaluateIPGroups(t.RemoteIP); act != "" {
		t.SetTX("ip_group_id", gid)
		t.SetTX("ip_group_action", act)
		if act == "whitelist" {
			t.SetTX("whitelisted", "1")
			return false, true
		}
		if act == "blacklist" && enforce {
			t.RuleID = "ipgroup:" + gid
			t.Msg = "命中黑名单 IP 组：" + gid
			finish(http.StatusForbidden, "deny")
			r.blockResponse(w, req, s, http.StatusForbidden, t.Msg)
			return true, false
		}
	}

	ja4 := t.GetTX("ja4")
	if ja4 == "" && tx.PeerTrusted(req, r.trustedPrefixes()) {
		ja4 = req.Header.Get("X-JA4")
	}
	if matched, act, src := ipg.CheckMaliciousJA4(ja4); matched {
		t.SetTX("malicious_ja4_source", src)
		t.AddFinding(tx.Finding{
			Phase: 1, RuleID: "ja4/malicious", Type: "bot",
			Severity: "HIGH", Score: 6,
			Message:  "命中恶意 JA4 指纹情报：" + src,
			Variable: "ja4", Evidence: ja4,
			File: "ipgroups",
		})
		if act == "block" && enforce {
			t.RuleID = "ja4/malicious"
			t.Msg = "命中恶意 JA4 指纹情报：" + src
			finish(http.StatusForbidden, "deny")
			r.blockResponse(w, req, s, http.StatusForbidden, t.Msg)
			return true, false
		}
	}
	return false, false
}

// maintenanceActive reports whether a site's 17A.6 TTL-bounded maintenance window is currently active.
// Returns (active, mode "observe"|"bypass"). Expired maintenance windows automatically deactivate.
func maintenanceActive(m *config.MaintenanceConfig, now time.Time) (bool, string) {
	if m == nil || !m.Enabled || strings.TrimSpace(m.ExpiresAt) == "" {
		return false, ""
	}
	exp, err := time.Parse(time.RFC3339, strings.TrimSpace(m.ExpiresAt))
	if err != nil || !now.Before(exp) {
		return false, ""
	}
	mode := strings.ToLower(strings.TrimSpace(m.Mode))
	if mode == "" {
		mode = "observe"
	}
	return true, mode
}

// handleSiteAuthEndpoint handles /__fbi_auth/login, /__fbi_auth/logout, and /__fbi_auth/request (17C.7).
func (r *Runtime) handleSiteAuthEndpoint(w http.ResponseWriter, req *http.Request, s *Site) bool {
	if s == nil || !strings.HasPrefix(req.URL.Path, "/__fbi_auth/") {
		return false
	}
	r.mu.RLock()
	mgr := r.siteAuth
	r.mu.RUnlock()
	if mgr == nil || s.Cfg.SiteAuth == nil {
		http.NotFound(w, req)
		return true
	}
	eff := config.EffectiveSiteAuth(s.Cfg.SiteAuth)
	now := time.Now()
	cfg := r.Config()
	trusted := r.trustedPrefixes()
	proxyHdr := ""
	if cfg != nil {
		proxyHdr = cfg.Server.ProxyIPHeader
	}
	clientIP := customrules.NormalizePenaltyIP(tx.ClientIP(req, proxyHdr, trusted))
	isHTTPS := req.TLS != nil || (tx.PeerTrusted(req, trusted) && strings.EqualFold(req.Header.Get("X-Forwarded-Proto"), "https"))

	switch req.URL.Path {
	case siteauth.LogoutPath:
		for _, name := range []string{siteauth.SiteCookieName, siteauth.SSOCookieName} {
			http.SetCookie(w, &http.Cookie{
				Name: name, Value: "", Path: "/", MaxAge: -1,
				HttpOnly: true, Secure: isHTTPS, SameSite: http.SameSiteLaxMode,
			})
		}
		http.Redirect(w, req, "/", http.StatusFound)
		return true

	case siteauth.RequestPath:
		if req.Method != http.MethodPost || !eff.AllowAccessRequest {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return true
		}
		req.Body = http.MaxBytesReader(w, req.Body, 64<<10)
		_ = req.ParseForm()
		user := req.FormValue("username")
		reason := req.FormValue("reason")
		if strings.TrimSpace(user) == "" {
			siteauth.RenderLoginPage(w, eff.LoginTitle, "/", "请填写申请人标识", eff.AllowAccessRequest)
			return true
		}
		ap := mgr.SubmitApprovalRequest(s.Cfg.ID, user, reason, clientIP, now)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/><title>访问申请已提交 · FBI-WAF</title><style>body{margin:0;min-height:100dvh;background:#f4f6f9;color:#1d2129;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;display:flex;align-items:center;justify-content:center;padding:24px}.card{width:min(100%,460px);background:#fff;border:1px solid #e5e6eb;border-radius:16px;box-shadow:0 12px 36px rgba(15,23,42,.06);overflow:hidden;text-align:center}.card:before{content:"";display:block;height:4px;background:#00b578}.body{padding:32px 26px}h2{margin:0 0 10px;font-size:20px}p{margin:0 0 18px;color:#4e5969;font-size:14px}code{display:inline-block;padding:4px 10px;border-radius:6px;background:#f7f8fa;border:1px solid #e5e6eb;font:600 13px ui-monospace,monospace;color:#1d2129}a{display:inline-flex;align-items:center;justify-content:center;min-height:38px;padding:0 20px;border-radius:8px;background:#00b578;color:#fff;text-decoration:none;font-weight:600;font-size:13.5px}</style></head><body><main class="card"><div class="body"><h2>访问申请已提交</h2><p>请等待管理员在控制台审批，您的申请单号：</p><p><code>` + html.EscapeString(ap.ID) + `</code></p><a href="/">返回首页</a></div></main></body></html>`))
		return true

	case siteauth.LoginPath:
		nextPath := siteauth.SafeReturnPath(req.URL.Query().Get("next"))
		if req.Method == http.MethodGet {
			siteauth.RenderLoginPage(w, eff.LoginTitle, nextPath, "", eff.AllowAccessRequest)
			return true
		}
		if req.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return true
		}
		req.Body = http.MaxBytesReader(w, req.Body, 64<<10)
		_ = req.ParseForm()
		nextPath = siteauth.SafeReturnPath(req.FormValue("next"))
		user := req.FormValue("username")
		pass := req.FormValue("password")
		ok, locked, reason := mgr.Authenticate(s.Cfg.ID, clientIP, user, pass, eff, now)
		if !ok {
			if locked {
				w.Header().Set("Retry-After", "60")
			}
			siteauth.RenderLoginPage(w, eff.LoginTitle, nextPath, reason, eff.AllowAccessRequest)
			return true
		}
		scope := s.Cfg.ID
		cookieName := siteauth.SiteCookieName
		if eff.UseUnifiedSSO {
			scope = "sso"
			cookieName = siteauth.SSOCookieName
		}
		tok := mgr.IssueSession(scope, user, time.Duration(eff.SessionTTLSec)*time.Second, now)
		http.SetCookie(w, &http.Cookie{
			Name:     cookieName,
			Value:    tok,
			Path:     "/",
			HttpOnly: true,
			Secure:   isHTTPS,
			SameSite: http.SameSiteLaxMode,
			MaxAge:   eff.SessionTTLSec,
		})
		http.Redirect(w, req, nextPath, http.StatusFound)
		return true
	}
	return false
}

// evaluateSiteAuth enforces 17C.7 per-site authentication & unified SSO before forwarding.
func (r *Runtime) evaluateSiteAuth(w http.ResponseWriter, req *http.Request, s *Site, t *tx.Transaction, enforce bool, finish func(int, string)) bool {
	if s == nil || s.Cfg.SiteAuth == nil || !s.Cfg.SiteAuth.Enabled || !enforce {
		return false
	}
	eff := config.EffectiveSiteAuth(s.Cfg.SiteAuth)
	if !siteauth.NeedsAuth(eff, req.URL.Path) {
		return false
	}
	r.mu.RLock()
	mgr := r.siteAuth
	r.mu.RUnlock()
	if mgr == nil {
		return false
	}
	now := time.Now()
	if user, ok := mgr.VerifySession(cookieValue(req, siteauth.SiteCookieName), s.Cfg.ID, false, now); ok {
		t.SetTX("site_auth_user", user)
		return false
	}
	if eff.UseUnifiedSSO {
		if user, ok := mgr.VerifySession(cookieValue(req, siteauth.SSOCookieName), s.Cfg.ID, true, now); ok {
			t.SetTX("site_auth_user", user)
			return false
		}
	}
	t.RuleID = "site_auth/required"
	t.Msg = "站点身份认证未通过"
	finish(http.StatusUnauthorized, "auth_required")
	siteauth.RenderLoginPage(w, eff.LoginTitle, req.URL.RequestURI(), "", eff.AllowAccessRequest)
	return true
}

// --- Management plane helpers ---

func (r *Runtime) IPGroupsManager() *ipgroups.Manager {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.ipGroups
}

func (r *Runtime) SiteAuthManager() *siteauth.Manager {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.siteAuth
}

func (r *Runtime) SyslogSender() *syslog.Sender {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.syslogSender
}

func (r *Runtime) ACMEManager() *acme.Manager {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.acmeMgr
}

func (r *Runtime) FeedHub() *feedhub.Hub {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.feedHub
}

func (r *Runtime) Analytics() *analytics.Collector {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.analytics
}

// evaluateFeedHub checks incoming traffic against merged authoritative open-source feeds.
func (r *Runtime) evaluateFeedHub(w http.ResponseWriter, req *http.Request, s *Site, t *tx.Transaction, enforce bool, finish func(int, string)) bool {
	r.mu.RLock()
	fh := r.feedHub
	r.mu.RUnlock()
	if fh == nil {
		return false
	}
	matched, act, fid, reason := fh.MatchThreat(t.RemoteIP, t.Host, req.URL.RequestURI())
	if !matched {
		return false
	}
	t.AddFinding(tx.Finding{
		Phase: 1, RuleID: "feedhub/" + fid, Type: "intel",
		Severity: "HIGH", Score: 7, Message: reason, File: "feedhub",
	})
	if act == "block" && enforce {
		t.RuleID = "feedhub/" + fid
		t.Msg = reason
		finish(http.StatusForbidden, "deny")
		r.blockResponse(w, req, s, http.StatusForbidden, reason)
		return true
	}
	return false
}

// evaluateSemanticModules17C9 executes all 15 17C.9.1 semantic modules honoring per-site/global policy.
func (r *Runtime) evaluateSemanticModules17C9(req *http.Request, s *Site, t *tx.Transaction) {
	cfg := r.Config()
	if cfg == nil || !cfg.Rules.Semantic || t.RuleEngineOff {
		return
	}
	var src *config.SemanticModulesConfig
	if s != nil && s.Cfg.SemanticModules != nil {
		src = s.Cfg.SemanticModules
	} else {
		src = cfg.SemanticModules
	}
	eff := config.EffectiveSemanticModules(src)
	pols := make(map[string]semantic.ModulePolicy, len(eff.Modules))
	for id, m := range eff.Modules {
		pols[id] = semantic.ModulePolicy{Mode: m.Mode, Level: m.Level}
	}
	args := make([]semantic.Arg, 0, len(t.Args.All)+4)
	args = append(args, semantic.Arg{Name: "uri", Value: req.URL.RequestURI(), Where: "uri"})
	for _, p := range t.Args.All {
		args = append(args, semantic.Arg{Name: p.Name, Value: p.Value, Where: p.Where})
	}
	for _, hdrName := range []string{"User-Agent", "Referer", "Cookie"} {
		if hv := req.Header.Get(hdrName); hv != "" {
			args = append(args, semantic.Arg{Name: hdrName, Value: hv, Where: "header"})
		}
	}
	for _, h := range semantic.EvaluateModules(args, req.Method, t.Host, req.Header, pols) {
		t.AddFinding(tx.Finding{
			Phase:    2,
			RuleID:   "semantic/" + h.ModuleID,
			Type:     h.ModuleID,
			Severity: h.Severity,
			Score:    h.Score,
			Message:  h.Msg,
			Variable: h.Field,
			Evidence: h.Evidence,
			File:     "semantic",
		})
		if h.Action == "block" && t.Action == "" {
			t.Action = "deny"
			t.RuleID = "semantic/" + h.ModuleID
			t.Msg = h.Msg
			if t.Status == 0 {
				t.Status = http.StatusForbidden
			}
		}
	}
}
