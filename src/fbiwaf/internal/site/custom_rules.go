package site

import (
	"net/http"
	"net/url"
	"strings"
	"time"

	"fbiwaf/internal/config"
	"fbiwaf/internal/customrules"
	"fbiwaf/internal/tx"
)

func buildCustomRuleInput(req *http.Request, s *Site, t *tx.Transaction, trustedPeer bool) customrules.RequestInput {
	cookies := make(map[string]string)
	for _, c := range req.Cookies() {
		cookies[c.Name] = c.Value
	}
	postVals := url.Values{}
	for _, p := range t.Args.All {
		if p.Where != "query" {
			postVals.Add(p.Name, p.Value)
		}
	}
	sid := cookieValue(req, "fbi_sid")
	if sid == "" {
		sid = cookieValue(req, waitingRoomCookieName(s))
	}
	host := t.Host
	if host == "" {
		host = req.Host
	}
	return customrules.RequestInput{
		SiteID:       s.Cfg.ID,
		Host:         host,
		Path:         req.URL.Path,
		Method:       req.Method,
		Query:        req.URL.Query(),
		Post:         postVals,
		Headers:      req.Header,
		Cookies:      cookies,
		Body:         string(t.Body),
		ClientIP:     t.RemoteIP,
		GeoCountry:   t.GetTX("geo_country"),
		GeoContinent: t.GetTX("geo_continent"),
		JA4: func() string {
			if j := t.GetTX("ja4"); j != "" {
				return j
			}
			if trustedPeer {
				return req.Header.Get("X-JA4")
			}
			return ""
		}(),
		SessionID: sid,
		Now:          time.Now(),
	}
}

// evaluateCustomRules runs 17C.8 site-level then global custom rules and checks active penalties.
// Returns (handled, whitelisted).
func (r *Runtime) evaluateCustomRules(w http.ResponseWriter, req *http.Request, s *Site, t *tx.Transaction, enforce bool, finish func(int, string)) (bool, bool) {
	var globalCR *customrules.Engine
	if snap := r.snap.Load(); snap != nil {
		globalCR = snap.globalCR
	}
	penalties := r.penalties

	var siteCR *customrules.Engine
	if s != nil {
		siteCR = s.cr
	}

	in := buildCustomRuleInput(req, s, t, tx.PeerTrusted(req, r.trustedPrefixes()))

	var res customrules.MatchResult
	var matchedScope string
	if siteCR != nil && siteCR.Len() > 0 {
		res = siteCR.Evaluate(in)
		if res.Matched {
			matchedScope = s.Cfg.ID
		}
		recordCustomLogHits(t, res.LogHits)
	}
	if !res.Matched && globalCR != nil && globalCR.Len() > 0 {
		gRes := globalCR.Evaluate(in)
		recordCustomLogHits(t, gRes.LogHits)
		if gRes.Matched {
			res = gRes
			matchedScope = ""
		}
	}

	if res.Matched {
		t.RuleID = "custom:" + res.RuleID
		t.Msg = "custom_rule[" + res.RuleName + "]: " + res.Type
		t.SetTX("custom_rule_id", res.RuleID)
		t.SetTX("custom_rule_type", res.Type)

		switch res.Type {
		case "whitelist", "allow":
			t.SetTX("whitelisted", "1")
			t.SetTX("custom_rule_whitelisted", res.RuleID)
			return false, true
		case "blacklist", "block":
			if enforce {
				st := res.StatusCode
				if st == 0 {
					st = config.DefaultCustomBlockStatusCode
				}
				finish(st, "deny")
				r.blockResponse(w, req, s, st, "命中自定义规则："+res.RuleName)
				return true, false
			}
		case "penalty":
			if enforce {
				ttl := time.Duration(res.PenaltyTTLSec) * time.Second
				if ttl <= 0 {
					ttl = time.Duration(config.DefaultCustomPenaltyTTLSec) * time.Second
				}
				if penalties != nil {
					penalties.Add(t.RemoteIP, matchedScope, res.RuleID, res.RuleName, ttl, in.Now)
				}
				st := res.StatusCode
				if st == 0 {
					st = http.StatusForbidden
				}
				finish(st, "deny")
				r.blockResponse(w, req, s, st, "触发惩罚封禁规则："+res.RuleName)
				return true, false
			}
		case "challenge":
			if enforce {
				mgr := s.ccm
				if mgr == nil {
					mgr = r.ccm
				}
				if mgr == nil || !mgr.ValidClearance(t.RemoteIP, req.UserAgent(), ccScope(s, req.Host), cookieValue(req, "fbiwaf_cc")) {
					r.serveChallengePage(w, req, t)
					finish(http.StatusTooManyRequests, "challenge")
					return true, false
				}
			}
		case "auth":
			if enforce && req.Header.Get("Authorization") == "" && cookieValue(req, "fbi_auth_session") == "" {
				w.Header().Set("WWW-Authenticate", `Basic realm="FBI-WAF Protected Site", charset="UTF-8"`)
				finish(http.StatusUnauthorized, "deny")
				r.blockResponse(w, req, s, http.StatusUnauthorized, "该路径需要身份认证："+res.RuleName)
				return true, false
			}
		case "redirect":
			if enforce && res.RedirectURL != "" {
				finish(http.StatusFound, "redirect")
				http.Redirect(w, req, res.RedirectURL, http.StatusFound)
				return true, false
			}
		}
	}

	// Check active penalty table (C03) if not whitelisted above.
	if enforce && penalties != nil {
		if pe, ok := penalties.Check(t.RemoteIP, s.Cfg.ID, in.Now); ok {
			t.RuleID = "custom:penalty:" + pe.RuleID
			t.Msg = "custom_rule_penalty[" + pe.RuleName + "]"
			finish(http.StatusForbidden, "deny")
			r.blockResponse(w, req, s, http.StatusForbidden, "当前 IP 处于惩罚封禁期："+pe.RuleName)
			return true, false
		}
	}

	return false, false
}

func recordCustomLogHits(t *tx.Transaction, hits []customrules.LogHit) {
	for _, h := range hits {
		t.AddFinding(tx.Finding{
			Phase:    1,
			RuleID:   "custom:" + h.RuleID,
			Type:     "custom_rule",
			Severity: "NOTICE",
			Score:    0,
			Message:  "custom_rule[" + h.RuleName + "] " + h.Type,
			File:     "custom_rules",
		})
	}
}

// --- Management plane & Prometheus metrics helpers ---

// CustomRuleStats returns hit statistics for a site (or global when siteID == "").
func (r *Runtime) CustomRuleStats(siteID string) customrules.EngineStats {
	if siteID == "" {
		r.mu.RLock()
		eng := r.globalCR
		r.mu.RUnlock()
		return eng.Stats()
	}
	s := r.findSite(siteID)
	if s == nil {
		return customrules.EngineStats{}
	}
	return s.cr.Stats()
}

// AllCustomRuleStats returns global stats, per-site stats, and penalty table stats for Prometheus export.
func (r *Runtime) AllCustomRuleStats() (customrules.EngineStats, map[string]customrules.EngineStats, customrules.PenaltyStats) {
	r.mu.RLock()
	globalEng := r.globalCR
	penalties := r.penalties
	sites := make([]*Site, len(r.sites))
	copy(sites, r.sites)
	r.mu.RUnlock()

	perSite := make(map[string]customrules.EngineStats, len(sites))
	for _, s := range sites {
		if s.cr != nil && s.cr.Len() > 0 {
			perSite[s.Cfg.ID] = s.cr.Stats()
		}
	}
	return globalEng.Stats(), perSite, penalties.Stats(time.Now())
}

// CustomRulePenalties lists active temporary penalties (optionally filtered by siteID).
func (r *Runtime) CustomRulePenalties(siteID string) []customrules.PenaltyEntry {
	r.mu.RLock()
	pt := r.penalties
	r.mu.RUnlock()
	return pt.List(siteID, time.Now())
}

// UnbanCustomRulePenalty removes matching penalty entries by IP/key.
func (r *Runtime) UnbanCustomRulePenalty(siteID, ipOrKey string) int {
	r.mu.RLock()
	pt := r.penalties
	r.mu.RUnlock()
	return pt.Unban(siteID, ipOrKey)
}

// UnbanCustomRulePenaltiesAll removes all penalties (optionally filtered by siteID).
func (r *Runtime) UnbanCustomRulePenaltiesAll(siteID string) int {
	r.mu.RLock()
	pt := r.penalties
	r.mu.RUnlock()
	return pt.UnbanAll(siteID)
}

// SandboxTestCustomRules runs a side-effect-free test against site + global rules (17C.8.4).
func (r *Runtime) SandboxTestCustomRules(siteID string, in customrules.RequestInput) customrules.SandboxResult {
	r.mu.RLock()
	cfg := r.cfg
	r.mu.RUnlock()
	if cfg == nil {
		return customrules.SandboxResult{}
	}
	var combined []config.CustomRule
	if siteID != "" {
		for _, s := range cfg.Sites {
			if s.ID == siteID {
				combined = append(combined, s.CustomRules...)
				break
			}
		}
	}
	// Global rules evaluate after site rules; adjust order offset if both exist so site rules win ties.
	if len(combined) > 0 && len(cfg.CustomRules) > 0 {
		maxOrder := 0
		for _, cr := range combined {
			if cr.Order > maxOrder {
				maxOrder = cr.Order
			}
		}
		for _, gr := range cfg.CustomRules {
			cp := gr
			cp.Order = maxOrder + 100000 + gr.Order
			combined = append(combined, cp)
		}
	} else {
		combined = append(combined, cfg.CustomRules...)
	}
	// Ensure unique IDs if a site rule and global rule share an ID during sandbox merge.
	seen := make(map[string]bool, len(combined))
	for i := range combined {
		if seen[combined[i].ID] {
			combined[i].ID = "global_" + combined[i].ID
		}
		seen[combined[i].ID] = true
	}
	eng, err := customrules.New(combined)
	if err != nil {
		return customrules.SandboxResult{}
	}
	if in.SiteID == "" {
		in.SiteID = siteID
	}
	if strings.TrimSpace(in.Method) == "" {
		in.Method = http.MethodGet
	}
	if in.Path == "" {
		in.Path = "/"
	}
	return eng.SandboxTest(in)
}
