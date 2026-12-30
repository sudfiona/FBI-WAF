package admin

import (
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"time"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
	"fbiwaf/internal/customrules"
)

type customRulesRuntime interface {
	CustomRuleStats(siteID string) customrules.EngineStats
	CustomRulePenalties(siteID string) []customrules.PenaltyEntry
	UnbanCustomRulePenalty(siteID, ipOrKey string) int
	UnbanCustomRulePenaltiesAll(siteID string) int
	SandboxTestCustomRules(siteID string, in customrules.RequestInput) customrules.SandboxResult
}

func (s *Server) customRulesRT() customRulesRuntime {
	if rt, ok := s.rt.(customRulesRuntime); ok {
		return rt
	}
	return nil
}

// v1CustomRules handles GET/PUT /api/v1/custom-rules (siteID=="") and /api/v1/sites/{id}/custom-rules.
func (s *Server) v1CustomRules(w http.ResponseWriter, r *http.Request, siteID string) {
	if !v1Method(w, r, "GET", "PUT") {
		return
	}
	cfg := s.rt.Config()
	var current []config.CustomRule
	if siteID == "" {
		current = cfg.CustomRules
	} else {
		idx := siteIndex(cfg, siteID)
		if idx < 0 {
			v1Error(w, 404, "site not found")
			return
		}
		current = cfg.Sites[idx].CustomRules
	}

	if r.Method == "GET" {
		if current == nil {
			current = []config.CustomRule{}
		}
		var stats customrules.EngineStats
		if cr := s.customRulesRT(); cr != nil {
			stats = cr.CustomRuleStats(siteID)
		}
		v1JSON(w, 200, "ok", map[string]any{
			"scope":     scopeLabel(siteID),
			"site_id":   siteID,
			"rules":     current,
			"stats":     stats,
			"conflicts": customrules.DetectConflicts(current),
		})
		return
	}

	var in struct {
		Rules []config.CustomRule `json:"rules"`
	}
	if !v1Decode(w, r, &in) {
		return
	}
	if in.Rules == nil {
		in.Rules = []config.CustomRule{}
	}
	// Auto-assign version increment & default order if unset.
	prevVer := make(map[string]int, len(current))
	for _, r := range current {
		prevVer[r.ID] = r.Version
	}
	for i := range in.Rules {
		if in.Rules[i].Version <= prevVer[in.Rules[i].ID] {
			in.Rules[i].Version = prevVer[in.Rules[i].ID] + 1
		}
	}
	if err := config.ValidateCustomRules(in.Rules); err != nil {
		v1Error(w, 400, err.Error())
		return
	}
	err := s.mutate(func(c *config.Config) error {
		cp := make([]config.CustomRule, len(in.Rules))
		copy(cp, in.Rules)
		if siteID == "" {
			c.CustomRules = cp
			return nil
		}
		idx := siteIndex(c, siteID)
		if idx < 0 {
			return errNotFound
		}
		c.Sites[idx].CustomRules = cp
		return nil
	})
	if err == nil && s.rt.Log() != nil {
		s.rt.Log().Write(audit.Event{
			Kind:   "management",
			Action: "custom_rules_update",
			Site:   siteID,
			Msg:    fmt.Sprintf("scope=%s rules=%d", scopeLabel(siteID), len(in.Rules)),
		})
	}
	s.v1Mutation(w, err, map[string]any{
		"scope":     scopeLabel(siteID),
		"site_id":   siteID,
		"rules":     in.Rules,
		"conflicts": customrules.DetectConflicts(in.Rules),
	})
}

// v1CustomRulesReorder handles POST /api/v1/custom-rules/reorder and /api/v1/sites/{id}/custom-rules/reorder.
func (s *Server) v1CustomRulesReorder(w http.ResponseWriter, r *http.Request, siteID string) {
	if !v1Method(w, r, "POST") {
		return
	}
	var in struct {
		Order []string `json:"order"`
	}
	if !v1Decode(w, r, &in) {
		return
	}
	if len(in.Order) == 0 {
		v1Error(w, 400, "order list is required")
		return
	}
	rank := make(map[string]int, len(in.Order))
	for i, id := range in.Order {
		rank[strings.TrimSpace(id)] = i + 1
	}

	var updated []config.CustomRule
	err := s.mutate(func(c *config.Config) error {
		var list *[]config.CustomRule
		if siteID == "" {
			list = &c.CustomRules
		} else {
			idx := siteIndex(c, siteID)
			if idx < 0 {
				return errNotFound
			}
			list = &c.Sites[idx].CustomRules
		}
		cp := make([]config.CustomRule, len(*list))
		copy(cp, *list)
		nextRank := len(in.Order) + 1
		for i := range cp {
			if pos, ok := rank[cp[i].ID]; ok {
				cp[i].Order = pos
			} else {
				cp[i].Order = nextRank
				nextRank++
			}
			cp[i].Version++
		}
		sort.SliceStable(cp, func(i, j int) bool {
			return cp[i].Order < cp[j].Order
		})
		*list = cp
		updated = cp
		return nil
	})
	if err == nil && s.rt.Log() != nil {
		s.rt.Log().Write(audit.Event{
			Kind:   "management",
			Action: "custom_rules_reorder",
			Site:   siteID,
			Msg:    fmt.Sprintf("reordered %d custom rules", len(updated)),
		})
	}
	s.v1Mutation(w, err, map[string]any{"rules": updated})
}

// v1CustomRulesSandboxTest handles POST /api/v1/custom-rules/test (side-effect-free, 17C.8.4).
func (s *Server) v1CustomRulesSandboxTest(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, "POST") {
		return
	}
	cr := s.customRulesRT()
	if cr == nil {
		v1Error(w, 501, "custom rules runtime unavailable")
		return
	}
	var in struct {
		SiteID       string            `json:"site_id"`
		Method       string            `json:"method"`
		Host         string            `json:"host"`
		Path         string            `json:"path"`
		Query        string            `json:"query"`
		Post         map[string]string `json:"post"`
		Headers      map[string]string `json:"headers"`
		Cookies      map[string]string `json:"cookies"`
		Body         string            `json:"body"`
		ClientIP     string            `json:"client_ip"`
		GeoCountry   string            `json:"geo_country"`
		GeoContinent string            `json:"geo_continent"`
		JA4          string            `json:"ja4"`
		SessionID    string            `json:"session_id"`
		Time         string            `json:"time"` // optional RFC3339 or HH:MM
	}
	if !v1Decode(w, r, &in) {
		return
	}
	var ip netip.Addr
	if strings.TrimSpace(in.ClientIP) != "" {
		parsed, err := netip.ParseAddr(strings.TrimSpace(in.ClientIP))
		if err != nil {
			v1Error(w, 400, "invalid client_ip")
			return
		}
		ip = parsed
	}
	qVals, _ := url.ParseQuery(strings.TrimPrefix(in.Query, "?"))
	pVals := url.Values{}
	for k, v := range in.Post {
		pVals.Set(k, v)
	}
	hdrs := http.Header{}
	for k, v := range in.Headers {
		hdrs.Set(k, v)
	}
	now := time.Now()
	if ts := strings.TrimSpace(in.Time); ts != "" {
		if parsed, err := time.Parse(time.RFC3339, ts); err == nil {
			now = parsed
		} else if parsed, err := time.Parse("15:04", ts); err == nil {
			now = time.Date(now.Year(), now.Month(), now.Day(), parsed.Hour(), parsed.Minute(), 0, 0, now.Location())
		}
	}

	res := cr.SandboxTestCustomRules(strings.TrimSpace(in.SiteID), customrules.RequestInput{
		SiteID:       strings.TrimSpace(in.SiteID),
		Host:         strings.TrimSpace(in.Host),
		Path:         in.Path,
		Method:       in.Method,
		Query:        qVals,
		Post:         pVals,
		Headers:      hdrs,
		Cookies:      in.Cookies,
		Body:         in.Body,
		ClientIP:     ip,
		GeoCountry:   strings.ToUpper(strings.TrimSpace(in.GeoCountry)),
		GeoContinent: strings.ToUpper(strings.TrimSpace(in.GeoContinent)),
		JA4:          strings.TrimSpace(in.JA4),
		SessionID:    strings.TrimSpace(in.SessionID),
		Now:          now,
	})
	v1JSON(w, 200, "ok", res)
}

// v1CustomRulePenalties handles GET /api/v1/custom-rules/penalties.
func (s *Server) v1CustomRulePenalties(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, "GET") {
		return
	}
	cr := s.customRulesRT()
	if cr == nil {
		v1Error(w, 501, "custom rules runtime unavailable")
		return
	}
	siteID := strings.TrimSpace(r.URL.Query().Get("site_id"))
	items := cr.CustomRulePenalties(siteID)
	if items == nil {
		items = []customrules.PenaltyEntry{}
	}
	v1JSON(w, 200, "ok", map[string]any{
		"site_id": siteID,
		"total":   len(items),
		"items":   items,
	})
}

// v1CustomRulePenaltiesUnban handles POST /api/v1/custom-rules/penalties/unban.
func (s *Server) v1CustomRulePenaltiesUnban(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, "POST") {
		return
	}
	cr := s.customRulesRT()
	if cr == nil {
		v1Error(w, 501, "custom rules runtime unavailable")
		return
	}
	var in struct {
		SiteID  string `json:"site_id"`
		IP      string `json:"ip"`
		Key     string `json:"key"`
		All     bool   `json:"all"`
		Confirm bool   `json:"confirm"`
	}
	if !v1Decode(w, r, &in) {
		return
	}
	removed := 0
	if in.All {
		if !in.Confirm {
			v1Error(w, 400, "clearing all penalties requires confirm=true")
			return
		}
		removed = cr.UnbanCustomRulePenaltiesAll(strings.TrimSpace(in.SiteID))
	} else {
		target := strings.TrimSpace(in.Key)
		if target == "" {
			target = strings.TrimSpace(in.IP)
		}
		if target == "" {
			v1Error(w, 400, "ip, key, or all=true is required")
			return
		}
		removed = cr.UnbanCustomRulePenalty(strings.TrimSpace(in.SiteID), target)
	}
	if s.rt.Log() != nil {
		s.rt.Log().Write(audit.Event{
			Kind:   "management",
			Action: "CUSTOM_RULE_PENALTY_UNBAN",
			Site:   in.SiteID,
			Msg:    fmt.Sprintf("removed=%d all=%v target=%s", removed, in.All, firstNonEmptyAdmin(in.Key, in.IP)),
		})
	}
	v1JSON(w, 200, "ok", map[string]any{"removed": removed})
}

func scopeLabel(siteID string) string {
	if siteID == "" {
		return "global"
	}
	return "site"
}

func firstNonEmptyAdmin(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return strings.TrimSpace(a)
	}
	return strings.TrimSpace(b)
}
