package site

import (
	"fbiwaf/internal/config"
	"fbiwaf/internal/fusion"
	"fbiwaf/internal/tx"
	"net/http"
	"net/url"
	"strings"
)

type hotlinkPolicy struct {
	paths      []string
	origins    map[string]bool
	allowEmpty bool
}

func compileHotlink(c config.Hotlink) *hotlinkPolicy {
	if !c.Enabled || config.ValidateHotlink(c) != nil {
		return nil
	}
	p := &hotlinkPolicy{paths: append([]string(nil), c.PathGlobs...), origins: make(map[string]bool, len(c.AllowedOrigins)), allowEmpty: c.AllowEmptyReferer}
	for _, raw := range c.AllowedOrigins {
		origin, _ := config.NormalizeHotlinkOrigin(raw)
		p.origins[origin] = true
	}
	return p
}

// hotlinkDenied is a bounded, local access policy. Referer is a browser hint,
// not authentication; neither a trusted Host header nor a matching URL prefix
// grants access. An explicit origin list is required by configuration validation.
func (s *Site) hotlinkDenied(req *http.Request) bool {
	p := s.hotlink
	if p == nil || (req.Method != http.MethodGet && req.Method != http.MethodHead) || !config.TamperPathInScope(p.paths, req.URL.Path) {
		return false
	}
	values := req.Header.Values("Referer")
	if len(values) == 0 || len(values) == 1 && values[0] == "" {
		return !p.allowEmpty
	}
	if len(values) != 1 || len(values[0]) > 8192 || strings.TrimSpace(values[0]) != values[0] || strings.ContainsAny(values[0], "#\\") {
		return true
	}
	for _, ch := range values[0] {
		if ch <= ' ' || ch == 0x7f {
			return true
		}
	}
	u, err := url.Parse(values[0])
	if err != nil || u.User != nil || u.Opaque != "" || u.Host == "" || u.Fragment != "" {
		return true
	}
	origin, err := config.NormalizeHotlinkOrigin(u.Scheme + "://" + u.Host)
	if err != nil {
		return true
	}
	return !p.origins[origin]
}

func hotlinkResult(t *tx.Transaction) fusion.Result {
	// Never retain Referer path/query/credentials in findings or evidence.
	const reason = "resource origin policy rejected request"
	t.AddFinding(tx.Finding{Phase: 1, RuleID: "cms/hotlink", Type: "hotlink", Score: 5, Severity: "HIGH", Message: reason, Variable: "REQUEST_HEADERS:Referer", File: "cms/hotlink", Tags: []string{"cms", "hotlink"}})
	if t.RuleID == "" {
		t.RuleID, t.Msg = "cms/hotlink", reason
	}
	return fusion.Result{TraceID: t.ID, Source: fusion.ModuleCMSHarden, Verdict: fusion.Block, RiskLevel: fusion.RiskHigh, Confidence: 1, Evidences: []fusion.Evidence{{Source: fusion.ModuleCMSHarden, AttackType: "hotlink", Confidence: 1, Reason: reason}}}
}
