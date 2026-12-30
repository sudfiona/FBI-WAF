package site

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"fbiwaf/internal/config"
)

var reExtScriptSrc = regexp.MustCompile(`(?i)<script\b[^>]*\bsrc\s*=\s*["'](https?://[^"'<>]+)["']`)

func effectivePageShield(s *Site, cfg *config.Config) *config.PageShieldConfig {
	if s != nil && s.Cfg.PageShield != nil {
		return s.Cfg.PageShield
	}
	if cfg != nil && cfg.PageShield != nil {
		return cfg.PageShield
	}
	return nil
}

// applyPageShieldHeaders hardens upstream Set-Cookie flags and applies site/global CSP / Permissions-Policy.
func applyPageShieldHeaders(w http.ResponseWriter, req *http.Request, s *Site, cfg *config.Config) {
	ps := effectivePageShield(s, cfg)
	if ps == nil || !ps.Enabled {
		return
	}
	if strings.TrimSpace(ps.ContentSecurityPolicy) != "" && w.Header().Get("Content-Security-Policy") == "" {
		if ps.CSPReportOnly {
			w.Header().Set("Content-Security-Policy-Report-Only", strings.TrimSpace(ps.ContentSecurityPolicy))
		} else {
			w.Header().Set("Content-Security-Policy", strings.TrimSpace(ps.ContentSecurityPolicy))
		}
	}
	if strings.TrimSpace(ps.PermissionsPolicy) != "" && w.Header().Get("Permissions-Policy") == "" {
		w.Header().Set("Permissions-Policy", strings.TrimSpace(ps.PermissionsPolicy))
	}
	if ps.HardenCookies {
		cookies := w.Header().Values("Set-Cookie")
		if len(cookies) > 0 {
			isHTTPS := req.TLS != nil || strings.EqualFold(req.Header.Get("X-Forwarded-Proto"), "https")
			w.Header().Del("Set-Cookie")
			for _, sc := range cookies {
				w.Header().Add("Set-Cookie", hardenSetCookie(sc, isHTTPS, ps.CookieSameSite))
			}
		}
	}
}

func hardenSetCookie(sc string, isHTTPS bool, sameSite string) string {
	low := strings.ToLower(sc)
	if !strings.Contains(low, "; httponly") && !strings.Contains(low, ";httponly") {
		sc += "; HttpOnly"
	}
	if isHTTPS && !strings.Contains(low, "; secure") && !strings.Contains(low, ";secure") {
		sc += "; Secure"
	}
	if !strings.Contains(low, "samesite=") {
		ss := strings.TrimSpace(sameSite)
		if ss == "" {
			ss = "Lax"
		}
		sc += "; SameSite=" + ss
	}
	return sc
}

// inspectPageShieldScripts detects unauthorized third-party <script src="https://...">
// injections (Magecart / client-side supply-chain skimmers).
func inspectPageShieldScripts(body []byte, s *Site, cfg *config.Config, reqHost string) (unauthorized []string, block bool) {
	ps := effectivePageShield(s, cfg)
	if ps == nil || !ps.Enabled || !ps.MonitorExternalScripts {
		return nil, false
	}
	matches := reExtScriptSrc.FindAllSubmatch(body, 64)
	if len(matches) == 0 {
		return nil, false
	}
	selfHost := strings.ToLower(extractHostnameOnly(reqHost))
	seen := make(map[string]struct{})
	for _, m := range matches {
		if len(m) < 2 {
			continue
		}
		u, err := url.Parse(string(m[1]))
		if err != nil || u.Hostname() == "" {
			continue
		}
		h := strings.ToLower(u.Hostname())
		if h == selfHost || isAllowedScriptHost(h, ps.AllowedScriptDomains) {
			continue
		}
		if _, dup := seen[h]; !dup {
			seen[h] = struct{}{}
			unauthorized = append(unauthorized, h)
		}
	}
	return unauthorized, ps.BlockUnauthorized
}

func isAllowedScriptHost(host string, allowed []string) bool {
	for _, raw := range allowed {
		a := strings.ToLower(strings.TrimSpace(raw))
		if a == "" {
			continue
		}
		if a == host || a == "*" {
			return true
		}
		if strings.HasPrefix(a, "*.") && strings.HasSuffix(host, a[1:]) {
			return true
		}
	}
	return false
}

// shouldStreamResponseDirectly reports whether an upstream response is binary/streaming
// (SSE, gRPC, video, audio, images, fonts, archives) and can bypass the 4 MiB RAM buffer
// for zero-copy streaming via copyBufPool.
func shouldStreamResponseDirectly(resp *http.Response, s *Site) bool {
	if resp == nil {
		return false
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	// Server-Sent Events (SSE / AI token streaming) & gRPC MUST stream immediately with Flush!
	if strings.Contains(ct, "text/event-stream") || strings.HasPrefix(ct, "application/grpc") {
		return true
	}
	// Large binary/media payloads never carry HTML/JSON leaks or tamper targets.
	if strings.HasPrefix(ct, "image/") && !strings.Contains(ct, "svg") {
		return true
	}
	if strings.HasPrefix(ct, "video/") || strings.HasPrefix(ct, "audio/") || strings.HasPrefix(ct, "font/") {
		return true
	}
	if strings.HasPrefix(ct, "application/octet-stream") ||
		strings.HasPrefix(ct, "application/zip") ||
		strings.HasPrefix(ct, "application/gzip") ||
		strings.HasPrefix(ct, "application/pdf") ||
		strings.HasPrefix(ct, "application/wasm") {
		return true
	}
	// Never stream HTML/JS/CSS when Tamper, Dynamic, LinkCrypt, or PageShield script monitor is on.
	_ = config.Version
	return false
}
