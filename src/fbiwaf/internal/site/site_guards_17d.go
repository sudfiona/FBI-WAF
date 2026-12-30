package site

import (
	"net/http"
	"path"
	"regexp"
	"strings"
	"time"

	"fbiwaf/internal/config"
)

var (
	rePhoneCN  = regexp.MustCompile(`\b1[3-9]\d{9}\b`)
	reIDCardCN = regexp.MustCompile(`\b[1-9]\d{5}(19|20)\d{2}(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\d{3}[0-9Xx]\b`)
	reBankCard = regexp.MustCompile(`\b[1-9]\d{15,18}\b`)
	rePrivKey  = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----`)
)

// GuardHit describes a match from per-site 17D static guards or content filters.
type GuardHit struct {
	RuleID string
	Reason string
	Status int
}

// CheckNoExecGuard enforces "no PHP/script execution under upload/cache directories"
// (Step 3 of the 18-step pipeline; cannot be bypassed by normal IP/URL whitelists).
func CheckNoExecGuard(req *http.Request, g *config.SiteGuardsConfig) *GuardHit {
	if req == nil || g == nil || len(g.NoExecPrefixes) == 0 {
		return nil
	}
	cleanPath := strings.ToLower(path.Clean("/" + req.URL.Path))
	if !strings.HasSuffix(cleanPath, ".php") && !strings.HasSuffix(cleanPath, ".phtml") &&
		!strings.HasSuffix(cleanPath, ".jsp") && !strings.HasSuffix(cleanPath, ".jspx") &&
		!strings.HasSuffix(cleanPath, ".asp") && !strings.HasSuffix(cleanPath, ".aspx") {
		return nil
	}
	for _, pref := range g.NoExecPrefixes {
		p := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(pref, "^")))
		if p == "" {
			continue
		}
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		if strings.HasPrefix(cleanPath, p) {
			return &GuardHit{
				RuleID: "guard/noexec_prefix",
				Reason: "禁止在受限目录执行脚本文件: " + p,
				Status: 403,
			}
		}
	}
	return nil
}

// CheckStaticGuards evaluates per-site restriction tables (denied extensions, denied URLs,
// required parameters, URL keywords, forbidden words) in Step 7 of the unified pipeline.
func CheckStaticGuards(req *http.Request, g *config.SiteGuardsConfig) *GuardHit {
	if req == nil || g == nil {
		return nil
	}
	status := g.BlockStatusCode
	if status == 0 {
		status = 403
	}
	rawPath := req.URL.Path
	lowPath := strings.ToLower(path.Clean("/" + rawPath))

	// Rich-text / URL filter exempt check (does not bypass noexec, which ran earlier).
	for _, ex := range g.URLFilterExempt {
		ep := strings.ToLower(strings.TrimSpace(ex))
		if ep != "" && strings.HasPrefix(lowPath, ep) {
			return nil
		}
	}

	// 1) Denied extensions (e.g. .sql, .bak, .swp, .env)
	if ext := strings.TrimPrefix(strings.ToLower(path.Ext(lowPath)), "."); ext != "" {
		for _, de := range g.DeniedExtensions {
			if ext == strings.TrimPrefix(strings.ToLower(strings.TrimSpace(de)), ".") {
				return &GuardHit{
					RuleID: "guard/denied_ext",
					Reason: "禁止访问受限文件扩展名: ." + ext,
					Status: status,
				}
			}
		}
	}

	// 2) Denied URL prefixes
	for _, du := range g.DeniedURLs {
		p := strings.ToLower(strings.TrimSpace(du))
		if p != "" && strings.HasPrefix(lowPath, p) {
			return &GuardHit{
				RuleID: "guard/denied_url",
				Reason: "禁止访问受限路径: " + p,
				Status: status,
			}
		}
	}

	// 3) Required params per URL prefix
	if len(g.RequiredParams) > 0 {
		q := req.URL.Query()
		for pref, params := range g.RequiredParams {
			p := strings.ToLower(strings.TrimSpace(pref))
			if p != "" && strings.HasPrefix(lowPath, p) {
				for _, pn := range params {
					pn = strings.TrimSpace(pn)
					if pn != "" && !q.Has(pn) {
						return &GuardHit{
							RuleID: "guard/required_param",
							Reason: "缺少受限路径必填参数: " + pn,
							Status: status,
						}
					}
				}
			}
		}
	}

	// 4) URL keywords
	rawURI := strings.ToLower(req.URL.RequestURI())
	for _, kw := range g.URLKeywords {
		k := strings.ToLower(strings.TrimSpace(kw))
		if k != "" && strings.Contains(rawURI, k) {
			return &GuardHit{
				RuleID: "guard/url_keyword",
				Reason: "命中 URL 关键词拦截",
				Status: status,
			}
		}
	}

	// 5) Forbidden words in query string
	rawQuery := strings.ToLower(req.URL.RawQuery)
	if rawQuery != "" {
		for _, fw := range g.ForbiddenWords {
			w := strings.ToLower(strings.TrimSpace(fw))
			if w != "" && strings.Contains(rawQuery, w) {
				return &GuardHit{
					RuleID: "guard/forbidden_word",
					Reason: "命中违禁词拦截",
					Status: status,
				}
			}
		}
	}

	return nil
}

// IsHWReadOnlyActive returns true if the site's time-bounded read-only drill mode is active.
func IsHWReadOnlyActive(g *config.SiteGuardsConfig, now time.Time) bool {
	if g == nil {
		return false
	}
	return g.HWMode.Active(now)
}

// FilterAndRedactResponse applies Step 16 response-body sensitive word replacement and PII redaction.
func FilterAndRedactResponse(body []byte, contentType string, g *config.SiteGuardsConfig) ([]byte, bool) {
	if g == nil || len(body) == 0 {
		return body, false
	}
	if !g.RedactPII && len(g.SensitiveWords) == 0 {
		return body, false
	}
	ct := strings.ToLower(contentType)
	if ct != "" && !strings.Contains(ct, "text/") && !strings.Contains(ct, "json") && !strings.Contains(ct, "xml") && !strings.Contains(ct, "javascript") {
		return body, false
	}
	out := string(body)
	changed := false

	for _, sw := range g.SensitiveWords {
		sw = strings.TrimSpace(sw)
		if sw != "" && strings.Contains(out, sw) {
			out = strings.ReplaceAll(out, sw, "***")
			changed = true
		}
	}

	if g.RedactPII {
		next := rePrivKey.ReplaceAllString(out, "[REDACTED_PRIVATE_KEY]")
		next = reIDCardCN.ReplaceAllStringFunc(next, func(s string) string {
			return s[:4] + "**********" + s[len(s)-4:]
		})
		next = reBankCard.ReplaceAllStringFunc(next, func(s string) string {
			return s[:4] + "********" + s[len(s)-4:]
		})
		next = rePhoneCN.ReplaceAllStringFunc(next, func(s string) string {
			return s[:3] + "****" + s[len(s)-4:]
		})
		if next != out {
			out = next
			changed = true
		}
	}

	if !changed {
		return body, false
	}
	return []byte(out), true
}
