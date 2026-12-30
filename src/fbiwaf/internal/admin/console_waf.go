package admin

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
	"fbiwaf/internal/feedhub"
	"fbiwaf/internal/semantic"
	"fbiwaf/internal/tx"
)

const (
	consoleCCWindow       = 10 * time.Second
	consoleCCLimit        = 180
	consoleCCAutoBanLimit = 300
	consoleCCBanTTL       = 5 * time.Minute
	consoleAttackBanTTL   = 10 * time.Minute
	consoleMaxTrackedIPs  = 4096
	consoleMaxInspectBody = 64 << 10
	consoleMaxBodyCap     = 256 << 10
)

var consoleScannerUAs = []string{
	"sqlmap",
	"nikto",
	"nessus",
	"acunetix",
	"masscan",
	"zgrab",
	"nuclei",
	"dirbuster",
	"gobuster",
	"hydra",
	"medusa",
	"wpscan",
	"wfuzz",
	"ffuf",
	"nmap scripting engine",
}

var consoleHoneypotPrefixes = []string{
	"/.env",
	"/.git",
	"/wp-login",
	"/wp-admin",
	"/wp-content",
	"/phpmyadmin",
	"/cgi-bin/",
	"/xmlrpc.php",
	"/actuator",
	"/vendor/phpunit",
	"/boaform",
	"/shell",
	"/etc/passwd",
}

var consoleBodySkipPrefixes = []string{
	"/api/v1/seclang/",
	"/api/v1/custom-rules",
	"/api/v1/rules",
	"/api/rules",
	"/api/test",
	"/api/config",
	"/api/v1/system/config-import",
	"/api/v1/ai/tasks",
	"/api/v1/samples",
	"/api/v1/sites",
	"/api/sites",
	"/api/v1/response-pages",
	"/api/v1/certs/",
	"/api/v1/system/console-cert",
	"/api/v1/ai/provider",
	"/api/v1/ai/prompts",
	"/api/v1/semantic/inspect",
	"/api/v1/semantic/smart/",
	"/api/v1/autoevolve/ingest",
	"/api/v1/zeroday/test",
	"/api/v1/dlp/test",
	"/api/v1/enterprise-shield",
	"/api/acl",
	"/api/cc",
}

type consoleShield struct {
	inspected       atomic.Int64
	blockedTotal    atomic.Int64
	blockedSemantic atomic.Int64
	blockedScanner  atomic.Int64
	blockedIntel    atomic.Int64
	blockedCC       atomic.Int64
	blockedMethod   atomic.Int64
	lastBlockedAt   atomic.Int64

	ccMu     sync.Mutex
	ccHits   map[string][]time.Time
	bans     map[string]time.Time
	policies map[string]semantic.ModulePolicy
}

func newConsoleShield() *consoleShield {
	eff := config.EffectiveSemanticModules(nil)
	pols := make(map[string]semantic.ModulePolicy, len(eff.Modules))
	for id := range eff.Modules {
		// Console already enforces strict same-origin CSRF checks in auth/v1Auth
		// with proper v1 envelope responses; avoid duplicate semantic csrf auto-bans.
		if id == "csrf" {
			pols[id] = semantic.ModulePolicy{Mode: "off", Level: "medium"}
			continue
		}
		pols[id] = semantic.ModulePolicy{Mode: "block", Level: "medium"}
	}
	return &consoleShield{
		ccHits:   make(map[string][]time.Time),
		bans:     make(map[string]time.Time),
		policies: pols,
	}
}

func (cs *consoleShield) Snapshot() map[string]any {
	now := time.Now()
	cs.ccMu.Lock()
	activeBans := 0
	for k, exp := range cs.bans {
		if now.After(exp) {
			delete(cs.bans, k)
		} else {
			activeBans++
		}
	}
	cs.ccMu.Unlock()

	lastAt := ""
	if ts := cs.lastBlockedAt.Load(); ts > 0 {
		lastAt = time.Unix(ts, 0).UTC().Format(time.RFC3339)
	}
	return map[string]any{
		"enabled":          true,
		"inspected":        cs.inspected.Load(),
		"blocked_total":    cs.blockedTotal.Load(),
		"blocked_semantic": cs.blockedSemantic.Load(),
		"blocked_scanner":  cs.blockedScanner.Load(),
		"blocked_intel":    cs.blockedIntel.Load(),
		"blocked_cc":       cs.blockedCC.Load(),
		"blocked_method":   cs.blockedMethod.Load(),
		"active_bans":      activeBans,
		"last_blocked_at":  lastAt,
	}
}

func (cs *consoleShield) recordBlock(cat string, now time.Time) {
	cs.blockedTotal.Add(1)
	cs.lastBlockedAt.Store(now.Unix())
	switch cat {
	case "semantic":
		cs.blockedSemantic.Add(1)
	case "scanner":
		cs.blockedScanner.Add(1)
	case "intel":
		cs.blockedIntel.Add(1)
	case "cc":
		cs.blockedCC.Add(1)
	case "method":
		cs.blockedMethod.Add(1)
	}
}

func (cs *consoleShield) isBanned(ipKey string, now time.Time) bool {
	cs.ccMu.Lock()
	defer cs.ccMu.Unlock()
	exp, ok := cs.bans[ipKey]
	if !ok {
		return false
	}
	if now.After(exp) {
		delete(cs.bans, ipKey)
		return false
	}
	return true
}

func (cs *consoleShield) banIP(ipKey string, dur time.Duration, now time.Time) {
	cs.ccMu.Lock()
	defer cs.ccMu.Unlock()
	if len(cs.bans) >= consoleMaxTrackedIPs {
		for k, exp := range cs.bans {
			if now.After(exp) {
				delete(cs.bans, k)
			}
		}
		if len(cs.bans) >= consoleMaxTrackedIPs {
			return
		}
	}
	cs.bans[ipKey] = now.Add(dur)
}

func (cs *consoleShield) allowCC(ipKey string, now time.Time) (allowed bool, shouldBan bool) {
	cs.ccMu.Lock()
	defer cs.ccMu.Unlock()
	cutoff := now.Add(-consoleCCWindow)
	if len(cs.ccHits) >= consoleMaxTrackedIPs {
		for k, list := range cs.ccHits {
			if len(list) == 0 || list[len(list)-1].Before(cutoff) {
				delete(cs.ccHits, k)
			}
		}
	}
	hits := cs.ccHits[ipKey]
	keep := hits[:0]
	for _, ts := range hits {
		if !ts.Before(cutoff) {
			keep = append(keep, ts)
		}
	}
	keep = append(keep, now)
	cs.ccHits[ipKey] = keep
	n := len(keep)
	if n > consoleCCLimit {
		return false, n >= consoleCCAutoBanLimit
	}
	return true, false
}

func matchIPList(ip netip.Addr, list []string) bool {
	if !ip.IsValid() || len(list) == 0 {
		return false
	}
	u := ip.Unmap()
	for _, raw := range list {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if p, err := netip.ParsePrefix(raw); err == nil {
			if p.Contains(u) {
				return true
			}
			continue
		}
		if a, err := netip.ParseAddr(raw); err == nil && a.Unmap() == u {
			return true
		}
	}
	return false
}

// matchNonWildcardIPList matches specific IPs or non-wildcard CIDRs (bits > 0),
// so explicit ManagementAllowedCIDR entries exempt trusted operators without
// turning 0.0.0.0/0 or ::/0 into a blanket WAF bypass.
func matchNonWildcardIPList(ip netip.Addr, list []string) bool {
	if !ip.IsValid() || len(list) == 0 {
		return false
	}
	u := ip.Unmap()
	for _, raw := range list {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if p, err := netip.ParsePrefix(raw); err == nil {
			if p.Bits() > 0 && p.Contains(u) {
				return true
			}
			continue
		}
		if a, err := netip.ParseAddr(raw); err == nil && a.Unmap() == u {
			return true
		}
	}
	return false
}

func isAllowedConsoleMethod(m string) bool {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions:
		return true
	default:
		return false
	}
}

func skipConsoleBodyInspect(path string) bool {
	for _, pfx := range consoleBodySkipPrefixes {
		if strings.HasPrefix(path, pfx) {
			return true
		}
	}
	return false
}

func checkConsoleScannerOrHoneypot(r *http.Request, cfg *config.Config) (bool, string) {
	rawPath := strings.ToLower(r.URL.Path)
	rawURI := strings.ToLower(r.URL.RequestURI())
	if strings.Contains(rawURI, "..") || strings.Contains(rawURI, "%2e%2e") || strings.Contains(rawURI, "\x00") || strings.Contains(rawURI, "%00") {
		return true, "path traversal or null-byte probe"
	}
	for _, pfx := range consoleHoneypotPrefixes {
		if strings.HasPrefix(rawPath, pfx) || strings.Contains(rawPath, pfx) {
			return true, "honeypot path probe: " + pfx
		}
	}
	if cfg != nil {
		for _, hp := range cfg.ACL.Honeypots {
			hp = strings.ToLower(strings.TrimSpace(hp))
			if hp != "" && strings.HasPrefix(rawPath, hp) {
				return true, "configured honeypot probe: " + hp
			}
		}
	}
	ua := strings.ToLower(r.UserAgent())
	if ua != "" {
		for _, sig := range consoleScannerUAs {
			if strings.Contains(ua, sig) {
				return true, "malicious scanner UA: " + sig
			}
		}
		if cfg != nil {
			for _, uab := range cfg.ACL.UABlacklist {
				uab = strings.ToLower(strings.TrimSpace(uab))
				if uab != "" && strings.Contains(ua, uab) {
					return true, "blocked UA signature: " + uab
				}
			}
		}
	}
	return false, ""
}

func setConsoleSecurityHeaders(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'")
	h.Set("X-FBI-WAF-Console-Shield", "active")
	if r.TLS != nil {
		h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	}
}

func writeConsoleBlock(w http.ResponseWriter, r *http.Request, status int, ruleID, msg string) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code":    status,
			"msg":     msg,
			"data":    nil,
			"rule_id": ruleID,
		})
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(msg + "\n"))
}

func (s *Server) auditConsoleBlock(r *http.Request, ip netip.Addr, status int, ruleID, msg string, now time.Time) {
	lg := s.rt.Log()
	if lg == nil {
		return
	}
	lg.Write(audit.Event{
		Time:     now,
		ID:       tx.NewID(),
		Site:     "console",
		ClientIP: ip.String(),
		Method:   sanitize(r.Method),
		URI:      sanitize(r.URL.RequestURI()),
		Host:     sanitize(r.Host),
		Status:   status,
		Action:   "deny",
		RuleID:   ruleID,
		Msg:      sanitize(msg),
		UA:       sanitize(r.UserAgent()),
	})
}

func (s *Server) consoleFeedHub() *feedhub.Hub {
	if rt, ok := s.rt.(interface{ FeedHub() *feedhub.Hub }); ok {
		return rt.FeedHub()
	}
	return nil
}

func (cs *consoleShield) wrap(s *Server, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cs == nil {
			next.ServeHTTP(w, r)
			return
		}
		setConsoleSecurityHeaders(w, r)

		now := s.now()
		ip := peerIP(r)
		ipKey := ip.String()
		isLoopback := ip.IsLoopback()
		isLocal := isLoopback || ip.IsPrivate()

		// 1. HTTP Method hardening
		if !isAllowedConsoleMethod(r.Method) {
			cs.recordBlock("method", now)
			s.auditConsoleBlock(r, ip, http.StatusMethodNotAllowed, "console-waf/method-deny", "不支持的 HTTP 请求方法", now)
			writeConsoleBlock(w, r, http.StatusMethodNotAllowed, "console-waf/method-deny", "控制台防护拦截：不允许的 HTTP 请求方法")
			return
		}

		// Always let lightweight local health probe pass without CC/semantic inspection.
		if r.URL.Path == "/healthz" {
			next.ServeHTTP(w, r)
			return
		}

		cs.inspected.Add(1)
		cfg := s.rt.Config()
		whitelisted := cfg != nil && (matchIPList(ip, cfg.ACL.IPWhitelist) || matchNonWildcardIPList(ip, cfg.Admin.ManagementAllowedCIDR))

		// 2. Active auto-ban & global IP blacklist
		if !whitelisted && !isLoopback {
			if cs.isBanned(ipKey, now) {
				cs.recordBlock("scanner", now)
				s.auditConsoleBlock(r, ip, http.StatusForbidden, "console-waf/auto-ban", "来源 IP 已被控制台自防护临时封禁", now)
				writeConsoleBlock(w, r, http.StatusForbidden, "console-waf/auto-ban", "控制台防护拦截：来源 IP 已被临时封禁")
				return
			}
			if cfg != nil && matchIPList(ip, cfg.ACL.IPBlacklist) {
				cs.recordBlock("intel", now)
				s.auditConsoleBlock(r, ip, http.StatusForbidden, "console-waf/ip-blacklist", "命中全局 IP 黑名单", now)
				writeConsoleBlock(w, r, http.StatusForbidden, "console-waf/ip-blacklist", "控制台防护拦截：来源 IP 在黑名单中")
				return
			}
		}

		// 3. Global OSINT Threat Intelligence (IP / CIDR reputation only; respects FeedHub MergeAction)
		if !whitelisted && !isLocal {
			if fh := s.consoleFeedHub(); fh != nil {
				if matched, action, feedID, reason := fh.MatchIPThreat(ip); matched && action == "block" {
					cs.recordBlock("intel", now)
					s.auditConsoleBlock(r, ip, http.StatusForbidden, "console-waf/threat-intel", "命中开源威胁情报: "+feedID+" "+reason, now)
					writeConsoleBlock(w, r, http.StatusForbidden, "console-waf/threat-intel", "控制台防护拦截：来源 IP 命中全球威胁情报黑名单 ("+feedID+")")
					return
				}
			}
		}

		// 4. Malicious scanner UA & honeypot / path traversal probes
		if blocked, reason := checkConsoleScannerOrHoneypot(r, cfg); blocked {
			cs.recordBlock("scanner", now)
			if !whitelisted && !isLoopback {
				cs.banIP(ipKey, consoleAttackBanTTL, now)
			}
			s.auditConsoleBlock(r, ip, http.StatusForbidden, "console-waf/scanner-or-honeypot", reason, now)
			writeConsoleBlock(w, r, http.StatusForbidden, "console-waf/scanner-or-honeypot", "控制台防护拦截：检测到恶意扫描或路径探测行为")
			return
		}

		// 5. Console CC / Flood rate limit
		if !whitelisted && !isLoopback {
			if ok, ban := cs.allowCC(ipKey, now); !ok {
				cs.recordBlock("cc", now)
				if ban {
					cs.banIP(ipKey, consoleCCBanTTL, now)
				}
				w.Header().Set("Retry-After", "30")
				s.auditConsoleBlock(r, ip, http.StatusTooManyRequests, "console-waf/cc-flood", "控制台请求频率超过安全阈值", now)
				writeConsoleBlock(w, r, http.StatusTooManyRequests, "console-waf/cc-flood", "控制台防护拦截：请求过于频繁，请稍后再试")
				return
			}
		}

		// 6. 15-Module Semantic Attack Detection (URI, query, headers, and safe JSON/form body)
		if r.URL.Path != "/api/test" {
			args := make([]semantic.Arg, 0, 8)
			if decodedPath, err := url.PathUnescape(r.URL.Path); err == nil {
				args = append(args, semantic.Arg{Name: "path", Value: decodedPath, Where: "uri"})
			} else {
				args = append(args, semantic.Arg{Name: "path", Value: r.URL.Path, Where: "uri"})
			}
			if r.URL.RawQuery != "" {
				if q, err := url.ParseQuery(r.URL.RawQuery); err == nil {
					for k, vals := range q {
						for _, v := range vals {
							args = append(args, semantic.Arg{Name: k, Value: v, Where: "query"})
						}
					}
				} else {
					args = append(args, semantic.Arg{Name: "raw_query", Value: r.URL.RawQuery, Where: "query"})
				}
			}
			for _, hdr := range []string{"User-Agent", "Referer", "Cookie", "X-Forwarded-For"} {
				if val := r.Header.Get(hdr); val != "" {
					args = append(args, semantic.Arg{Name: hdr, Value: val, Where: "header"})
				}
			}

			if (r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch) &&
				r.Body != nil && r.ContentLength <= consoleMaxBodyCap && !skipConsoleBodyInspect(r.URL.Path) {
				bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, consoleMaxInspectBody+1))
				if err == nil && len(bodyBytes) > 0 {
					if len(bodyBytes) <= consoleMaxInspectBody {
						r.Body = io.NopCloser(bytes.NewReader(bodyBytes))
						args = append(args, semantic.Arg{Name: "body", Value: string(bodyBytes), Where: "body"})
					} else {
						// Restore full body stream if larger than our inspection cap.
						r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(bodyBytes), r.Body))
						args = append(args, semantic.Arg{Name: "body", Value: string(bodyBytes[:consoleMaxInspectBody]), Where: "body"})
					}
				}
			}

			if len(args) > 0 {
				hits := semantic.EvaluateModules(args, r.Method, r.Host, r.Header, cs.policies)
				for _, h := range hits {
					if h.Action == "block" {
						cs.recordBlock("semantic", now)
						if !whitelisted && !isLoopback {
							cs.banIP(ipKey, consoleCCBanTTL, now)
						}
						ruleID := "console-waf/semantic/" + h.ModuleID
						s.auditConsoleBlock(r, ip, http.StatusForbidden, ruleID, h.Msg, now)
						writeConsoleBlock(w, r, http.StatusForbidden, ruleID, "控制台防护拦截：检测到高危攻击载荷 ("+h.ModuleID+")")
						return
					}
				}
			}
		}

		next.ServeHTTP(w, r)
	})
}

func (s *Server) v1SystemConsoleShield(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, http.MethodGet) {
		return
	}
	v1JSON(w, http.StatusOK, "ok", s.shield.Snapshot())
}
