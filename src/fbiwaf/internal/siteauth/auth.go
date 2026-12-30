package siteauth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"html"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"fbiwaf/internal/bcrypt"
	"fbiwaf/internal/config"
)

const (
	SiteCookieName     = "fbi_auth_session"
	SSOCookieName      = "fbi_sso_session"
	LoginPath          = "/__fbi_auth/login"
	LogoutPath         = "/__fbi_auth/logout"
	RequestPath        = "/__fbi_auth/request"
	MaxFailEntries     = 65536 // 11.2 bounded map
	MaxApprovalEntries = 4096  // 11.2 bounded map
)

// AccessApproval represents a visitor's self-service authorization request (17C.7.3).
type AccessApproval struct {
	ID         string    `json:"id"`
	SiteID     string    `json:"site_id"`
	Username   string    `json:"username"`
	Reason     string    `json:"reason"`
	ClientIP   string    `json:"client_ip"`
	Status     string    `json:"status"` // pending|approved|rejected
	Note       string    `json:"note,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	ReviewedAt time.Time `json:"reviewed_at,omitempty"`
}

type failState struct {
	count       int
	lockedUntil time.Time
}

// Manager implements 17C.7 per-site authentication, unified SSO cookies, brute-force lockout, and approvals.
type Manager struct {
	mu        sync.RWMutex
	secret    []byte
	fails     map[string]*failState
	approvals map[string]*AccessApproval
	approved  map[string]bool // "siteID|username" -> approved
}

// NewManager constructs a site authentication manager backed by secret.
func NewManager(secret []byte) *Manager {
	sec := append([]byte(nil), secret...)
	if len(sec) < 16 {
		sec = make([]byte, 32)
		_, _ = rand.Read(sec)
	}
	return &Manager{
		secret:    sec,
		fails:     make(map[string]*failState),
		approvals: make(map[string]*AccessApproval),
		approved:  make(map[string]bool),
	}
}

// NeedsAuth reports whether reqPath requires authentication under cfg.
func NeedsAuth(cfg config.SiteAuthConfig, reqPath string) bool {
	if !cfg.Enabled {
		return false
	}
	if strings.HasPrefix(reqPath, "/__fbi_auth/") || strings.HasPrefix(reqPath, "/__fbi_wr/") || strings.HasPrefix(reqPath, "/.fbiwaf/") {
		return false
	}
	matchPrefix := func() bool {
		for _, p := range cfg.PathPrefixes {
			if p != "" && strings.HasPrefix(reqPath, p) {
				return true
			}
		}
		return false
	}
	switch cfg.Mode {
	case "conditional":
		return matchPrefix()
	case "skip_conditional":
		return !matchPrefix()
	default:
		return true
	}
}

// IssueSession creates an HMAC-SHA256 signed session token (scope = siteID or "sso").
func (m *Manager) IssueSession(scope, username string, ttl time.Duration, now time.Time) string {
	if now.IsZero() {
		now = time.Now()
	}
	exp := now.Add(ttl).Unix()
	payload := fmt.Sprintf("%s|%s|%d", scope, username, exp)
	sig := m.sign(payload)
	return base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." + sig
}

// VerifySession validates a signed session token for siteID (or unified SSO).
func (m *Manager) VerifySession(token, siteID string, allowSSO bool, now time.Time) (string, bool) {
	if token == "" {
		return "", false
	}
	if now.IsZero() {
		now = time.Now()
	}
	dot := strings.LastIndexByte(token, '.')
	if dot <= 0 || dot >= len(token)-1 {
		return "", false
	}
	raw, err := base64.RawURLEncoding.DecodeString(token[:dot])
	if err != nil {
		return "", false
	}
	payload := string(raw)
	if !hmac.Equal([]byte(m.sign(payload)), []byte(token[dot+1:])) {
		return "", false
	}
	parts := strings.Split(payload, "|")
	if len(parts) != 3 {
		return "", false
	}
	scope, user := parts[0], parts[1]
	exp, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil || now.Unix() > exp {
		return "", false
	}
	if scope == siteID || (allowSSO && scope == "sso") {
		return user, true
	}
	return "", false
}

// Authenticate verifies username & password against cfg.Users with brute-force lockout protection.
func (m *Manager) Authenticate(siteID, clientIP, username, password string, cfg config.SiteAuthConfig, now time.Time) (ok bool, locked bool, reason string) {
	if now.IsZero() {
		now = time.Now()
	}
	eff := config.EffectiveSiteAuth(&cfg)
	lockKey := siteID + "|" + clientIP + "|" + strings.ToLower(strings.TrimSpace(username))

	m.mu.Lock()
	fs := m.fails[lockKey]
	if fs != nil && now.Before(fs.lockedUntil) {
		m.mu.Unlock()
		return false, true, "登录失败次数过多，已临时锁定"
	}
	m.mu.Unlock()

	var matchedUser *config.SiteAuthUser
	for i := range eff.Users {
		if strings.EqualFold(eff.Users[i].Username, strings.TrimSpace(username)) {
			matchedUser = &eff.Users[i]
			break
		}
	}
	valid := matchedUser != nil && !matchedUser.Disabled && bcrypt.CompareHashAndPassword([]byte(matchedUser.PasswordHash), []byte(password)) == nil

	m.mu.Lock()
	defer m.mu.Unlock()
	if valid {
		delete(m.fails, lockKey)
		return true, false, ""
	}
	if m.fails[lockKey] == nil {
		if len(m.fails) >= MaxFailEntries {
			for k, v := range m.fails {
				if v.lockedUntil.IsZero() || !now.Before(v.lockedUntil) {
					delete(m.fails, k)
					if len(m.fails) < MaxFailEntries {
						break
					}
				}
			}
		}
		if len(m.fails) < MaxFailEntries {
			m.fails[lockKey] = &failState{}
		}
	}
	if m.fails[lockKey] != nil {
		m.fails[lockKey].count++
		if m.fails[lockKey].count >= eff.MaxFailAttempts {
			m.fails[lockKey].lockedUntil = now.Add(time.Duration(eff.LockoutSec) * time.Second)
			m.fails[lockKey].count = 0
			return false, true, "连续认证失败，账号已临时锁定"
		}
	}
	return false, false, "用户名或密码错误"
}

// SubmitApprovalRequest records a visitor access request for admin review (17C.7.3).
func (m *Manager) SubmitApprovalRequest(siteID, username, reason, clientIP string, now time.Time) AccessApproval {
	if now.IsZero() {
		now = time.Now()
	}
	var b [8]byte
	_, _ = rand.Read(b[:])
	ap := AccessApproval{
		ID:        "apr_" + hex.EncodeToString(b[:]),
		SiteID:    siteID,
		Username:  strings.TrimSpace(username),
		Reason:    strings.TrimSpace(reason),
		ClientIP:  clientIP,
		Status:    "pending",
		CreatedAt: now,
	}
	m.mu.Lock()
	if len(m.approvals) >= MaxApprovalEntries {
		// Evict oldest reviewed entry first; if still full, drop oldest pending to keep bounded.
		var victim string
		var oldest time.Time
		for k, v := range m.approvals {
			if victim == "" || v.CreatedAt.Before(oldest) {
				victim = k
				oldest = v.CreatedAt
			}
		}
		if victim != "" {
			delete(m.approvals, victim)
		}
	}
	m.approvals[ap.ID] = &ap
	m.mu.Unlock()
	return ap
}

// DecideApproval approves or rejects a pending access request.
func (m *Manager) DecideApproval(id string, approve bool, note string, now time.Time) (AccessApproval, bool) {
	if now.IsZero() {
		now = time.Now()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	ap, ok := m.approvals[id]
	if !ok {
		return AccessApproval{}, false
	}
	if approve {
		ap.Status = "approved"
		m.approved[ap.SiteID+"|"+strings.ToLower(ap.Username)] = true
	} else {
		ap.Status = "rejected"
	}
	ap.Note = strings.TrimSpace(note)
	ap.ReviewedAt = now
	return *ap, true
}

// ListApprovals returns access requests filtered by optional siteID.
func (m *Manager) ListApprovals(siteID string) []AccessApproval {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]AccessApproval, 0, len(m.approvals))
	for _, ap := range m.approvals {
		if siteID != "" && ap.SiteID != siteID {
			continue
		}
		out = append(out, *ap)
	}
	return out
}

// SafeReturnPath sanitizes redirect target after login to prevent open redirects.
func SafeReturnPath(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") || strings.HasPrefix(raw, `/\`) {
		return "/"
	}
	return raw
}

// RenderLoginPage writes a self-contained, zero-external-resource HTML login page (17C.7.3).
func RenderLoginPage(w http.ResponseWriter, title, nextPath, errMsg string, allowRequest bool) {
	if title == "" {
		title = "站点身份认证"
	}
	nextPath = SafeReturnPath(nextPath)
	errBlock := ""
	if errMsg != "" {
		errBlock = `<div class="err">` + html.EscapeString(errMsg) + `</div>`
	}
	reqBlock := ""
	if allowRequest {
		reqBlock = `<hr/><form method="POST" action="` + RequestPath + `"><p class="sub">尚未开通访问权限？提交授权申请：</p>` +
			`<input name="username" placeholder="申请人标识" required />` +
			`<input name="reason" placeholder="申请理由" required />` +
			`<button type="submit" class="sec">提交访问申请</button></form>`
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = fmt.Fprintf(w, `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/><meta name="color-scheme" content="light dark"/>`+
		`<title>%s · FBI-WAF</title><style>:root{color-scheme:light dark;--accent:#00b578;--bg:#f4f6f9;--card:#fff;--ink:#1d2129;--muted:#4e5969;--line:#e5e6eb;--soft:#f7f8fa;--ok-soft:#e6f8f1;--bad:#f53f3f;--bad-soft:#ffece8}*{box-sizing:border-box}`+
		`body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;background:radial-gradient(ellipse 80%% 45%% at 50%% -10%%,rgba(0,181,120,.12),transparent 70%%),var(--bg);color:var(--ink);display:flex;align-items:center;justify-content:center;min-height:100dvh;margin:0;padding:24px 16px}`+
		`.box{background:var(--card);border:1px solid var(--line);border-radius:16px;width:min(420px,100%%);box-shadow:0 12px 36px rgba(15,23,42,.06);overflow:hidden}`+
		`.box:before{content:"";display:block;height:4px;background:linear-gradient(90deg,#087f68,#00b578)}`+
		`.head{display:flex;align-items:center;justify-content:space-between;padding:14px 22px;border-bottom:1px solid var(--line);font-size:14px;font-weight:700}`+
		`.pill{display:inline-flex;align-items:center;gap:6px;padding:3px 10px;border-radius:999px;background:var(--ok-soft);color:var(--accent);font-size:11.5px;font-weight:600}`+
		`.body{padding:28px 26px 26px}h1{font-size:20px;margin:0 0 6px;letter-spacing:-.02em}.lead{font-size:13px;color:var(--muted);margin:0 0 18px}`+
		`input{width:100%%;padding:10px 12px;margin:6px 0 12px;border-radius:8px;border:1px solid var(--line);background:var(--soft);color:var(--ink);font-size:14px}`+
		`input:focus{outline:none;border-color:var(--accent);box-shadow:0 0 0 3px rgba(0,181,120,.16)}`+
		`button{width:100%%;min-height:40px;border:0;border-radius:8px;background:var(--accent);color:#fff;font-size:14px;font-weight:600;cursor:pointer}`+
		`button:hover{filter:brightness(.95)}.sec{background:var(--soft);color:var(--ink);border:1px solid var(--line)}`+
		`hr{border:0;border-top:1px solid var(--line);margin:18px 0}.err{background:var(--bad-soft);color:var(--bad);padding:10px 12px;border-radius:8px;margin-bottom:14px;font-size:13px}.sub{font-size:12.5px;color:var(--muted);margin:0 0 8px}`+
		`@media(prefers-color-scheme:dark){:root{--bg:#0b111e;--card:#131b2c;--ink:#f1f5f9;--muted:#94a3b8;--line:#24314a;--soft:#182236;--ok-soft:rgba(11,193,140,.16);--accent:#0bc18c;--bad:#fda4af;--bad-soft:rgba(244,63,94,.16)}}</style></head>`+
		`<body><main class="box"><header class="head"><span>FBI-WAF</span><span class="pill">站点身份认证</span></header><div class="body"><h1>%s</h1><p class="lead">该站点已启用前置安全身份验证，请登录后继续访问。</p>%s<form method="POST" action="%s"><input type="hidden" name="next" value="%s"/>`+
		`<input name="username" placeholder="用户名" autocomplete="username" required />`+
		`<input name="password" type="password" placeholder="密码" autocomplete="current-password" required />`+
		`<button type="submit">验证并继续访问</button></form>%s</div></main></body></html>`,
		html.EscapeString(title), html.EscapeString(title), errBlock, LoginPath, html.EscapeString(nextPath), reqBlock)
}

func (m *Manager) sign(payload string) string {
	m.mu.RLock()
	sec := m.secret
	m.mu.RUnlock()
	mac := hmac.New(sha256.New, sec)
	mac.Write([]byte(payload))
	return hex.EncodeToString(mac.Sum(nil))
}
