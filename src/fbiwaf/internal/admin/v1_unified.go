package admin

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"time"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/autoevolve"
	"fbiwaf/internal/baseline"
	"fbiwaf/internal/bot"
	"fbiwaf/internal/config"
	"fbiwaf/internal/fusion"
	"fbiwaf/internal/geoip"
	"fbiwaf/internal/policyir"
	"fbiwaf/internal/rules"
	"fbiwaf/internal/seclang"
	"fbiwaf/internal/semantic"
	"fbiwaf/internal/zeroday"
)

func (s *Server) recompilePolicyIR(cfg *config.Config, reason string) *policyir.Snapshot {
	if s.policyIR == nil || cfg == nil {
		return nil
	}
	var activeRules, gatedRules int
	if s.rt != nil {
		if eng := s.rt.Engine(); eng != nil {
			st := eng.Stats()
			activeRules = st.Rules
			gatedRules = st.Gated
		}
	}
	cmsCount := 0
	if s.cms != nil {
		cmsCount = s.cms.EnabledCount()
	}
	snap, _ := s.policyIR.CompileAndSwap(policyir.CompileInput{
		Config:          cfg,
		ActiveRules:     activeRules,
		GatedRules:      gatedRules,
		SemanticPacks:   len(semantic.ActivePacks()),
		EnabledCMSCount: cmsCount,
		Reason:          reason,
	})
	return snap
}

func (s *Server) v1PolicySnapshot(w http.ResponseWriter, r *http.Request, path string) {
	if s.policyIR == nil {
		v1Error(w, 503, "policyir store unavailable")
		return
	}
	switch path {
	case "/policy-snapshot":
		if !v1Method(w, r, http.MethodGet) {
			return
		}
		snap := s.policyIR.Load()
		if snap == nil {
			snap = s.recompilePolicyIR(s.rt.Config(), "lazy-init")
		}
		v1JSON(w, 200, "ok", map[string]any{
			"current": snap.Summary(),
			"history": s.policyIR.History(),
		})
	case "/policy-snapshot/compile":
		if !v1Method(w, r, http.MethodPost) {
			return
		}
		snap := s.recompilePolicyIR(s.rt.Config(), "manual-compile")
		v1JSON(w, 200, "统一策略快照已原子编译并切换", snap.Summary())
	case "/policy-snapshot/rollback":
		if !v1Method(w, r, http.MethodPost) {
			return
		}
		var in struct {
			Revision uint64 `json:"revision"`
		}
		if !v1Decode(w, r, &in) {
			return
		}
		snap, err := s.policyIR.Rollback(in.Revision)
		if err != nil {
			v1Error(w, 404, err.Error())
			return
		}
		v1JSON(w, 200, fmt.Sprintf("策略快照已回滚至修订 #%d", in.Revision), snap.Summary())
	}
}

// AggregatedEvent models SafeLine's "攻击事件" (session-level grouped attack view).
type AggregatedEvent struct {
	EventID    string    `json:"event_id"`
	Site       string    `json:"site"`
	ClientIP   string    `json:"client_ip"`
	Country    string    `json:"country"`
	IsIDC      bool      `json:"is_idc"`
	AttackType string    `json:"attack_type"`
	Action     string    `json:"action"`
	Count      int       `json:"count"`
	MaxScore   int       `json:"max_score"`
	FirstSeen  time.Time `json:"first_seen"`
	LastSeen   time.Time `json:"last_seen"`
	LatestURI  string    `json:"latest_uri"`
	LatestRule string    `json:"latest_rule"`
	TraceIDs   []string  `json:"trace_ids"`
}

func primaryEventType(ev audit.Event) string {
	for _, tp := range ev.Types {
		if s := strings.TrimSpace(tp); s != "" {
			return s
		}
	}
	return ""
}

func (s *Server) recentAuditEvents(limit int) []audit.Event {
	if s.rt == nil || s.rt.Log() == nil {
		return nil
	}
	return s.rt.Log().Recent(limit)
}

func (s *Server) v1EventsAggregated(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, http.MethodGet) {
		return
	}
	siteFilter := strings.TrimSpace(r.URL.Query().Get("site"))
	events := s.recentAuditEvents(1000)

	groups := map[string]*AggregatedEvent{}
	order := []string{}
	for _, ev := range events {
		if ev.Kind == "management" {
			continue
		}
		if siteFilter != "" && ev.Site != siteFilter {
			continue
		}
		act := strings.ToLower(strings.TrimSpace(ev.Action))
		if act == "" || act == "pass" || act == "allow" {
			continue
		}
		atype := primaryEventType(ev)
		if atype == "" {
			atype = strings.TrimSpace(ev.RuleID)
		}
		if atype == "" {
			atype = "general"
		}
		bucket := ev.Time.Truncate(10 * time.Minute).Unix()
		key := fmt.Sprintf("%s|%s|%s|%d", ev.Site, ev.ClientIP, atype, bucket)
		g, ok := groups[key]
		if !ok {
			country := ev.Country
			isIDC := false
			if s.geo != nil {
				if ip, err := netip.ParseAddr(ev.ClientIP); err == nil {
					info := s.geo.Lookup(ip)
					if country == "" {
						country = info.Country
					}
					isIDC = info.IsIDC
				}
			}
			g = &AggregatedEvent{
				EventID:    fmt.Sprintf("evt_%d_%d", bucket, len(order)+1),
				Site:       ev.Site,
				ClientIP:   ev.ClientIP,
				Country:    country,
				IsIDC:      isIDC,
				AttackType: atype,
				Action:     ev.Action,
				FirstSeen:  ev.Time,
				LastSeen:   ev.Time,
				LatestURI:  ev.URI,
				LatestRule: ev.RuleID,
			}
			groups[key] = g
			order = append(order, key)
		}
		g.Count++
		if ev.Score > g.MaxScore {
			g.MaxScore = ev.Score
		}
		if ev.Time.Before(g.FirstSeen) {
			g.FirstSeen = ev.Time
		}
		if ev.Time.After(g.LastSeen) {
			g.LastSeen = ev.Time
			g.LatestURI = ev.URI
			g.LatestRule = ev.RuleID
		}
		if ev.ID != "" && len(g.TraceIDs) < 10 {
			g.TraceIDs = append(g.TraceIDs, ev.ID)
		}
	}

	items := make([]AggregatedEvent, 0, len(order))
	for _, k := range order {
		items = append(items, *groups[k])
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].LastSeen.After(items[j].LastSeen)
	})
	v1JSON(w, 200, "ok", map[string]any{
		"total": len(items),
		"items": items,
	})
}

// v1AnalyticsReports serves unified BT-WAF IP/URI/Rule reports and SafeLine Security Posture.
func (s *Server) v1AnalyticsReports(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, http.MethodGet) {
		return
	}
	events := s.recentAuditEvents(1000)

	type ipRow struct {
		IP         string   `json:"ip"`
		Country    string   `json:"country"`
		IsIDC      bool     `json:"is_idc"`
		Total      int      `json:"total"`
		Blocked    int      `json:"blocked"`
		Types      []string `json:"types"`
		LastSeen   string   `json:"last_seen"`
		typeSet    map[string]bool
		lastSeenTS time.Time
	}
	type uriRow struct {
		URI     string `json:"uri"`
		Site    string `json:"site"`
		Total   int    `json:"total"`
		Blocked int    `json:"blocked"`
		TopType string `json:"top_type"`
	}
	type ruleRow struct {
		RuleID    string `json:"rule_id"`
		Hits      int    `json:"hits"`
		Blocked   int    `json:"blocked"`
		SampleURI string `json:"sample_uri"`
		LastSeen  string `json:"last_seen"`
	}

	ipMap := map[string]*ipRow{}
	uriMap := map[string]*uriRow{}
	ruleMap := map[string]*ruleRow{}

	for _, ev := range events {
		if ev.Kind == "management" {
			continue
		}
		blocked := strings.EqualFold(ev.Action, "deny") || strings.EqualFold(ev.Action, "block") || strings.EqualFold(ev.Action, "ban")
		if ev.ClientIP != "" {
			ir, ok := ipMap[ev.ClientIP]
			if !ok {
				country := ev.Country
				isIDC := false
				if s.geo != nil {
					if a, err := netip.ParseAddr(ev.ClientIP); err == nil {
						info := s.geo.Lookup(a)
						if country == "" {
							country = info.Country
						}
						isIDC = info.IsIDC
					}
				}
				ir = &ipRow{IP: ev.ClientIP, Country: country, IsIDC: isIDC, typeSet: map[string]bool{}}
				ipMap[ev.ClientIP] = ir
			}
			ir.Total++
			if blocked {
				ir.Blocked++
			}
			for _, tp := range ev.Types {
				if tp = strings.TrimSpace(tp); tp != "" {
					ir.typeSet[tp] = true
				}
			}
			if ev.Time.After(ir.lastSeenTS) {
				ir.lastSeenTS = ev.Time
				ir.LastSeen = ev.Time.UTC().Format(time.RFC3339)
			}
		}
		if ev.URI != "" {
			uk := ev.Site + "|" + ev.URI
			ur, ok := uriMap[uk]
			if !ok {
				ur = &uriRow{URI: ev.URI, Site: ev.Site, TopType: primaryEventType(ev)}
				uriMap[uk] = ur
			}
			ur.Total++
			if blocked {
				ur.Blocked++
			}
			if ur.TopType == "" {
				ur.TopType = primaryEventType(ev)
			}
		}
		if ev.RuleID != "" {
			rr, ok := ruleMap[ev.RuleID]
			if !ok {
				rr = &ruleRow{RuleID: ev.RuleID, SampleURI: ev.URI}
				ruleMap[ev.RuleID] = rr
			}
			rr.Hits++
			if blocked {
				rr.Blocked++
			}
			rr.LastSeen = ev.Time.UTC().Format(time.RFC3339)
		}
	}

	ipList := make([]ipRow, 0, len(ipMap))
	for _, r := range ipMap {
		for t := range r.typeSet {
			r.Types = append(r.Types, t)
		}
		sort.Strings(r.Types)
		ipList = append(ipList, *r)
	}
	sort.Slice(ipList, func(i, j int) bool { return ipList[i].Total > ipList[j].Total })
	if len(ipList) > 50 {
		ipList = ipList[:50]
	}

	uriList := make([]uriRow, 0, len(uriMap))
	for _, r := range uriMap {
		uriList = append(uriList, *r)
	}
	sort.Slice(uriList, func(i, j int) bool { return uriList[i].Total > uriList[j].Total })
	if len(uriList) > 50 {
		uriList = uriList[:50]
	}

	ruleList := make([]ruleRow, 0, len(ruleMap))
	for _, r := range ruleMap {
		ruleList = append(ruleList, *r)
	}
	sort.Slice(ruleList, func(i, j int) bool { return ruleList[i].Hits > ruleList[j].Hits })
	if len(ruleList) > 50 {
		ruleList = ruleList[:50]
	}

	posture := s.computePosture()

	v1JSON(w, 200, "ok", map[string]any{
		"ip_report":   ipList,
		"uri_report":  uriList,
		"rule_report": ruleList,
		"posture":     posture,
	})
}

type postureFinding struct {
	ID       string `json:"id"`
	Severity string `json:"severity"` // high | medium | low
	Title    string `json:"title"`
	Detail   string `json:"detail"`
	Route    string `json:"route"`
	Action   string `json:"action"`
}

func (s *Server) computePosture() map[string]any {
	cfg := s.rt.Config()
	score := 100
	findings := []postureFinding{}

	if cfg != nil {
		if cfg.Mode != config.ModeBlock || cfg.Rules.AuditOnly {
			score -= 20
			findings = append(findings, postureFinding{
				ID: "global_mode", Severity: "high",
				Title:  "全局防护未处于阻断态",
				Detail: fmt.Sprintf("当前全局模式为 %s（audit_only=%v），攻击请求不会被在线阻断。", cfg.Mode, cfg.Rules.AuditOnly),
				Route:  "semantics", Action: "前往开启阻断",
			})
		}
		if len(cfg.Sites) == 0 {
			score -= 10
			findings = append(findings, postureFinding{
				ID: "no_sites", Severity: "low",
				Title:  "尚未配置受保护业务站点",
				Detail: "请至少添加一个业务应用并配置回源地址，以启用全链路防护。",
				Route:  "sites", Action: "添加站点",
			})
		}
		noHTTPS := 0
		monitorSites := 0
		for _, st := range cfg.Sites {
			if st.SSL.CertFile == "" && !st.ForceHTTPS {
				noHTTPS++
			}
			if st.Mode == config.ModeMonitor || st.Mode == config.ModeOff {
				monitorSites++
			}
		}
		if noHTTPS > 0 {
			score -= 12
			findings = append(findings, postureFinding{
				ID: "sites_no_https", Severity: "medium",
				Title:  fmt.Sprintf("%d 个站点未启用 HTTPS / 强制加密", noHTTPS),
				Detail: "建议通过 ACME 免费申请证书并开启一键强制 HTTPS 跳转。",
				Route:  "certs", Action: "配置 HTTPS 证书",
			})
		}
		if monitorSites > 0 {
			score -= 10
			findings = append(findings, postureFinding{
				ID: "sites_monitor", Severity: "medium",
				Title:  fmt.Sprintf("%d 个站点处于观察或停用模式", monitorSites),
				Detail: "确认无误报后建议切换为阻断模式。",
				Route:  "sites", Action: "检查站点模式",
			})
		}
		if !cfg.Rules.Semantic {
			score -= 15
			findings = append(findings, postureFinding{
				ID: "semantic_off", Severity: "high",
				Title:  "语义分析引擎未启用",
				Detail: "开启 15 模块语义分析可显著提升 SQLi/XSS/RCE 变形载荷检出率。",
				Route:  "semantics", Action: "启用语义引擎",
			})
		}
	}
	if s.spider != nil && !s.spider.Policy().Enabled {
		score -= 5
		findings = append(findings, postureFinding{
			ID: "fake_spider_off", Severity: "low",
			Title:  "假蜘蛛 rDNS 反向校验未启用",
			Detail: "开启后可自动识别伪装百度/Google 爬虫 UA 的恶意采集器。",
			Route:  "http_flood", Action: "配置假蜘蛛校验",
		})
	}
	if score < 0 {
		score = 0
	}
	grade := "优秀"
	if score < 60 {
		grade = "高风险"
	} else if score < 85 {
		grade = "待加固"
	}
	return map[string]any{
		"score":    score,
		"grade":    grade,
		"findings": findings,
	}
}

func (s *Server) v1CMSProfiles(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, http.MethodGet, http.MethodPut) {
		return
	}
	if s.cms == nil {
		v1Error(w, 503, "cms registry unavailable")
		return
	}
	if r.Method == http.MethodGet {
		v1JSON(w, 200, "ok", map[string]any{
			"total":      len(s.cms.List()),
			"enabled":    s.cms.EnabledCount(),
			"categories": s.cms.Categories(),
			"items":      s.cms.List(),
		})
		return
	}
	var in struct {
		ID      string `json:"id"`
		Enabled bool   `json:"enabled"`
	}
	if !v1Decode(w, r, &in) {
		return
	}
	if !s.cms.SetEnabled(in.ID, in.Enabled) {
		v1Error(w, 404, "CMS profile not found")
		return
	}
	s.recompilePolicyIR(s.rt.Config(), "cms-profile-toggle:"+in.ID)
	v1JSON(w, 200, "CMS 专项防护策略已更新", map[string]any{
		"id":      in.ID,
		"enabled": in.Enabled,
		"items":   s.cms.List(),
	})
}

func (s *Server) v1GeoIP(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, http.MethodGet, http.MethodPut) {
		return
	}
	if s.geo == nil {
		v1Error(w, 503, "geoip engine unavailable")
		return
	}
	if r.Method == http.MethodGet {
		resp := map[string]any{"policy": s.geo.Policy()}
		if rawIP := strings.TrimSpace(r.URL.Query().Get("lookup")); rawIP != "" {
			if addr, err := netip.ParseAddr(rawIP); err == nil {
				resp["lookup"] = s.geo.Evaluate(addr)
			} else {
				v1Error(w, 400, "invalid lookup ip")
				return
			}
		}
		v1JSON(w, 200, "ok", resp)
		return
	}
	var pol geoip.Policy
	if !v1Decode(w, r, &pol) {
		return
	}
	s.geo.SetPolicy(pol)
	v1JSON(w, 200, "地区与 IDC 访问策略已生效", map[string]any{"policy": s.geo.Policy()})
}

func (s *Server) v1BotPolicy(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, http.MethodGet, http.MethodPut) {
		return
	}
	if s.spider == nil {
		v1Error(w, 503, "bot verifier unavailable")
		return
	}
	if r.Method == http.MethodGet {
		v1JSON(w, 200, "ok", map[string]any{
			"policy": s.spider.Policy(),
			"stats":  s.spider.Stats(),
		})
		return
	}
	var pol bot.SpiderPolicy
	if !v1Decode(w, r, &pol) {
		return
	}
	s.spider.SetPolicy(pol)
	v1JSON(w, 200, "假蜘蛛 rDNS 校验策略已生效", map[string]any{
		"policy": s.spider.Policy(),
		"stats":  s.spider.Stats(),
	})
}

func (s *Server) v1SemanticPacks(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, http.MethodGet) {
		return
	}
	packs := semantic.ActivePacks()
	v1JSON(w, 200, "ok", map[string]any{
		"total": len(packs),
		"items": packs,
	})
}

func (s *Server) v1Approvals(w http.ResponseWriter, r *http.Request, path string) {
	if s.approvals == nil {
		v1Error(w, 503, "approval manager unavailable")
		return
	}
	if path == "/approvals" {
		if !v1Method(w, r, http.MethodGet, http.MethodPost) {
			return
		}
		if r.Method == http.MethodGet {
			status := strings.TrimSpace(r.URL.Query().Get("status"))
			items := s.approvals.List(status)
			v1JSON(w, 200, "ok", map[string]any{
				"pending": s.approvals.PendingCount(),
				"total":   len(items),
				"items":   items,
			})
			return
		}
		var in struct {
			Type   string         `json:"type"`
			Title  string         `json:"title"`
			Reason string         `json:"reason"`
			Before map[string]any `json:"before"`
			After  map[string]any `json:"after"`
		}
		if !v1Decode(w, r, &in) {
			return
		}
		if strings.TrimSpace(in.Title) == "" {
			v1Error(w, 400, "title required")
			return
		}
		requester := "admin"
		if u, _, ok := r.BasicAuth(); ok && u != "" {
			requester = u
		}
		rec := s.approvals.Submit(in.Type, in.Title, requester, in.Reason, in.Before, in.After)
		if s.rt != nil && s.rt.Log() != nil {
			s.rt.Log().Write(audit.Event{Time: s.now(), Kind: "management", Action: "APPROVAL_SUBMIT", Msg: rec.ID + " " + rec.Title})
		}
		v1JSON(w, 200, "变更审批单已提交", rec)
		return
	}

	if !v1Method(w, r, http.MethodPost) {
		return
	}
	rest := strings.TrimPrefix(path, "/approvals/")
	parts := strings.Split(rest, "/")
	if len(parts) != 2 {
		v1Error(w, 404, "invalid approval action path")
		return
	}
	id, action := parts[0], parts[1]
	var in struct {
		Message string `json:"message"`
	}
	if r.ContentLength > 0 {
		if !v1Decode(w, r, &in) {
			return
		}
	}
	operator := "admin"
	if u, _, ok := r.BasicAuth(); ok && u != "" {
		operator = u
	}
	var (
		rec any
		err error
	)
	switch action {
	case "approve":
		rec, err = s.approvals.Decide(id, operator, in.Message, true)
	case "reject":
		rec, err = s.approvals.Decide(id, operator, in.Message, false)
	case "rollback":
		rec, err = s.approvals.Rollback(id, operator, in.Message)
	default:
		v1Error(w, 404, "unknown approval action")
		return
	}
	if err != nil {
		v1Error(w, 409, err.Error())
		return
	}
	if s.rt != nil && s.rt.Log() != nil {
		s.rt.Log().Write(audit.Event{Time: s.now(), Kind: "management", Action: "APPROVAL_" + strings.ToUpper(action), Msg: id})
	}
	v1JSON(w, 200, "审批操作已完成", rec)
}

func (s *Server) v1CRS4(w http.ResponseWriter, r *http.Request, path string) {
	if s.crs4 == nil {
		v1Error(w, 503, "crs4 catalog unavailable")
		return
	}
	if path == "/crs4/catalog" {
		if !v1Method(w, r, http.MethodGet) {
			return
		}
		pol, fams := s.crs4.Snapshot()
		v1JSON(w, 200, "ok", map[string]any{
			"policy":   pol,
			"active":   s.crs4.ActiveCount(),
			"total":    len(fams),
			"families": fams,
		})
		return
	}
	if !v1Method(w, r, http.MethodPut) {
		return
	}
	var in struct {
		ParanoiaLevel     int             `json:"paranoia_level"`
		InboundThreshold  int             `json:"inbound_threshold"`
		OutboundThreshold int             `json:"outbound_threshold"`
		SamplingPercent   int             `json:"sampling_percent"`
		EnforcementMode   string          `json:"enforcement_mode"`
		Toggles           map[string]bool `json:"toggles"`
	}
	if !v1Decode(w, r, &in) {
		return
	}
	pol := s.crs4.UpdatePolicy(seclang.CRS4Policy{
		ParanoiaLevel:     in.ParanoiaLevel,
		InboundThreshold:  in.InboundThreshold,
		OutboundThreshold: in.OutboundThreshold,
		SamplingPercent:   in.SamplingPercent,
		EnforcementMode:   in.EnforcementMode,
	}, in.Toggles)
	if s.rt != nil && s.rt.Engine() != nil {
		semOn := true
		if cfg := s.rt.Config(); cfg != nil {
			semOn = cfg.Rules.Semantic
		}
		s.rt.Engine().SetOptions(rules.Options{
			Paranoia:          pol.ParanoiaLevel,
			InboundThreshold:  pol.InboundThreshold,
			OutboundThreshold: pol.OutboundThreshold,
			Semantic:          semOn,
		})
	}
	_, fams := s.crs4.Snapshot()
	v1JSON(w, 200, "核心规则集策略与规则族已生效", map[string]any{
		"policy":   pol,
		"active":   s.crs4.ActiveCount(),
		"families": fams,
	})
}

func (s *Server) v1SemanticInspect(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, http.MethodPost) {
		return
	}
	var in struct {
		Sample string `json:"sample"`
	}
	if !v1Decode(w, r, &in) {
		return
	}
	if len(in.Sample) > 8192 {
		v1Error(w, 400, "sample exceeds 8192 bytes")
		return
	}
	sqlAST := semantic.AnalyzeSQLAST(in.Sample)
	xssAST := semantic.AnalyzeXSSAST(in.Sample)
	sqlHits := semantic.SQLi(in.Sample)
	xssHits := semantic.XSS(in.Sample)
	v1JSON(w, 200, "ok", map[string]any{
		"sql_ast":      sqlAST,
		"xss_ast":      xssAST,
		"sql_findings": sqlHits,
		"xss_findings": xssHits,
	})
}

func (s *Server) v1Baseline(w http.ResponseWriter, r *http.Request, path string) {
	if s.baselineEng == nil {
		v1Error(w, 503, "baseline engine unavailable")
		return
	}
	switch {
	case path == "/baseline":
		if !v1Method(w, r, http.MethodGet, http.MethodPut) {
			return
		}
		if r.Method == http.MethodGet {
			v1JSON(w, 200, "ok", map[string]any{
				"config":          s.baselineEng.Config(),
				"profiles":        s.baselineEng.Profiles(),
				"recommendations": s.baselineEng.Recommendations(),
			})
			return
		}
		var cfg baseline.Config
		if !v1Decode(w, r, &cfg) {
			return
		}
		saved := s.baselineEng.SetConfig(cfg)
		v1JSON(w, 200, "行为基线与 RASP 反向联动策略已保存", map[string]any{"config": saved})

	case path == "/baseline/recommendations":
		if !v1Method(w, r, http.MethodPost) {
			return
		}
		var in struct {
			SiteID string `json:"site_id"`
			Route  string `json:"route"`
			Param  string `json:"param"`
			RuleID string `json:"rule_id"`
			Reason string `json:"reason"`
			TTLSec int    `json:"ttl_sec"`
		}
		if !v1Decode(w, r, &in) {
			return
		}
		if strings.TrimSpace(in.SiteID) == "" || strings.TrimSpace(in.Route) == "" {
			v1Error(w, 400, "site_id and route required")
			return
		}
		rec := s.baselineEng.SuggestWhitelist(in.SiteID, in.Route, in.Param, in.RuleID, in.Reason, in.TTLSec)
		v1JSON(w, 200, "自学习白名单建议已生成", rec)

	case strings.HasPrefix(path, "/baseline/recommendations/"):
		if !v1Method(w, r, http.MethodPost) {
			return
		}
		rest := strings.TrimPrefix(path, "/baseline/recommendations/")
		parts := strings.Split(rest, "/")
		if len(parts) != 2 || (parts[1] != "approve" && parts[1] != "reject") {
			v1Error(w, 404, "invalid recommendation action")
			return
		}
		op := "admin"
		if u, _, ok := r.BasicAuth(); ok && u != "" {
			op = u
		}
		rec, err := s.baselineEng.DecideRecommendation(parts[0], op, parts[1] == "approve")
		if err != nil {
			v1Error(w, 409, err.Error())
			return
		}
		v1JSON(w, 200, "白名单推荐状态已更新", rec)

	case path == "/baseline/rasp-correlate":
		if !v1Method(w, r, http.MethodPost) {
			return
		}
		var in struct {
			TraceID string `json:"trace_id"`
			Sink    string `json:"sink"`
			Blocked bool   `json:"blocked"`
		}
		if !v1Decode(w, r, &in) {
			return
		}
		corr := s.baselineEng.CorrelateRASP(in.TraceID, in.Sink, in.Blocked)
		if corr.Matched && corr.AutoBanSec > 0 && s.rt != nil {
			_ = s.rt.BanIP(corr.ClientIP, corr.AutoBanSec)
		}
		if corr.Matched && in.Blocked && s.autoEvolve != nil {
			s.autoEvolve.IngestIncident(autoevolve.Incident{
				Kind:       "rasp_caught",
				Source:     "rasp",
				SiteID:     corr.SiteID,
				ClientIP:   corr.ClientIP,
				Payload:    in.Sink + ":" + in.TraceID,
				AttackType: in.Sink,
				TraceID:    in.TraceID,
				BypassNote: "RASP 运行时阻断绕过事件自动反哺边界学习",
			})
		}
		v1JSON(w, 200, "ok", corr)

	default:
		v1Error(w, 404, "baseline endpoint not found")
	}
}

func (s *Server) v1DLP(w http.ResponseWriter, r *http.Request, path string) {
	if path == "/dlp/policy" {
		if !v1Method(w, r, http.MethodGet, http.MethodPut) {
			return
		}
		if r.Method == http.MethodGet {
			v1JSON(w, 200, "ok", map[string]any{"policy": fusion.ActiveDLPPolicy()})
			return
		}
		var pol fusion.DLPPolicy
		if !v1Decode(w, r, &pol) {
			return
		}
		saved := fusion.SetDLPPolicy(pol)
		v1JSON(w, 200, "响应侧 DLP 脱敏策略已更新", map[string]any{"policy": saved})
		return
	}
	if !v1Method(w, r, http.MethodPost) {
		return
	}
	var in struct {
		Sample string `json:"sample"`
	}
	if !v1Decode(w, r, &in) {
		return
	}
	if len(in.Sample) > 16384 {
		v1Error(w, 400, "sample exceeds 16 KiB")
		return
	}
	res := fusion.ScanResponseWithDLP(fusion.HTTPResponseContext{
		TraceID:             "dlp-preview",
		Body:                []byte(in.Sample),
		EnableMaskSensitive: true,
	}, fusion.ActiveDLPPolicy())
	v1JSON(w, 200, "ok", map[string]any{
		"masked_sample": string(res.MaskedBody),
		"evidences":     res.Evidences,
	})
}

func (s *Server) v1ClusterOps(w http.ResponseWriter, r *http.Request, path string) {
	if path == "/cluster/origin-check" {
		if !v1Method(w, r, http.MethodGet) {
			return
		}
		cfg := s.rt.Config()
		type siteCheck struct {
			SiteID          string   `json:"site_id"`
			Name            string   `json:"name"`
			RunMode         string   `json:"run_mode"`
			HasOriginHMAC   bool     `json:"has_origin_hmac"`
			HasForceHTTPS   bool     `json:"has_force_https"`
			HasTamperHeal   bool     `json:"has_tamper_auto_restore"`
			RiskLevel       string   `json:"risk_level"`
			Recommendations []string `json:"recommendations"`
		}
		checks := []siteCheck{}
		if cfg != nil {
			for _, st := range cfg.Sites {
				var recs []string
				if strings.TrimSpace(st.OriginAuthSecret) == "" {
					recs = append(recs, "建议配置 origin_auth_secret 启用回源 HMAC 防绕过鉴权")
				}
				if !st.ForceHTTPS && st.SSL.CertFile == "" {
					recs = append(recs, "建议启用强制 HTTPS 与 TLS 证书")
				}
				if st.Tamper && !st.TamperAutoRestore {
					recs = append(recs, "建议开启 tamper_auto_restore 实现防篡改零中断回填")
				}
				risk := "low"
				if len(recs) >= 2 {
					risk = "high"
				} else if len(recs) == 1 {
					risk = "medium"
				}
				checks = append(checks, siteCheck{
					SiteID:          st.ID,
					Name:            st.Name,
					RunMode:         st.RunMode,
					HasOriginHMAC:   strings.TrimSpace(st.OriginAuthSecret) != "",
					HasForceHTTPS:   st.ForceHTTPS || st.SSL.CertFile != "",
					HasTamperHeal:   st.TamperAutoRestore,
					RiskLevel:       risk,
					Recommendations: recs,
				})
			}
		}
		trustedCount := 0
		if cfg != nil {
			trustedCount = len(cfg.Server.TrustedProxies)
		}
		v1JSON(w, 200, "ok", map[string]any{
			"trusted_proxies_count": trustedCount,
			"sites":                 checks,
		})
		return
	}

	if !v1Method(w, r, http.MethodPost) {
		return
	}
	var in struct {
		IP      string `json:"ip"`
		Seconds int    `json:"seconds"`
		Reason  string `json:"reason"`
	}
	if !v1Decode(w, r, &in) {
		return
	}
	if in.Seconds <= 0 {
		in.Seconds = 3600
	}
	if _, err := netip.ParseAddr(strings.TrimSpace(in.IP)); err != nil {
		v1Error(w, 400, "invalid IP address")
		return
	}
	if s.rt != nil {
		if err := s.rt.BanIP(strings.TrimSpace(in.IP), in.Seconds); err != nil {
			v1Error(w, 400, err.Error())
			return
		}
	}
	nodeCount := 1
	if s.nodes != nil {
		if n := len(s.nodes.List()); n > 0 {
			nodeCount = n
		}
	}
	if s.rt != nil && s.rt.Log() != nil {
		s.rt.Log().Write(audit.Event{Time: s.now(), Kind: "management", Action: "CLUSTER_BAN_BROADCAST", ClientIP: in.IP, Msg: fmt.Sprintf("ttl=%ds nodes=%d reason=%s", in.Seconds, nodeCount, in.Reason)})
	}
	v1JSON(w, 200, "全集群封禁指令已广播", map[string]any{
		"ip":          in.IP,
		"seconds":     in.Seconds,
		"nodes_count": nodeCount,
	})
}

func (s *Server) v1AutoEvolve(w http.ResponseWriter, r *http.Request, path string) {
	if s.autoEvolve == nil {
		v1Error(w, 503, "autoevolve engine unavailable")
		return
	}
	switch {
	case path == "/autoevolve":
		if !v1Method(w, r, http.MethodGet) {
			return
		}
		v1JSON(w, 200, "ok", s.autoEvolve.Status())

	case path == "/autoevolve/config":
		if !v1Method(w, r, http.MethodPut) {
			return
		}
		var cfg autoevolve.Config
		if !v1Decode(w, r, &cfg) {
			return
		}
		saved := s.autoEvolve.SetConfig(cfg)
		if s.rt != nil && s.rt.Log() != nil {
			s.rt.Log().Write(audit.Event{Time: s.now(), Kind: "management", Action: "AUTOEVOLVE_CONFIG", Msg: fmt.Sprintf("enabled=%v mode=%s domains=%d", saved.Enabled, saved.Mode, len(saved.EnabledDomains))})
		}
		v1JSON(w, 200, "全防御自迭代引擎配置已生效", map[string]any{"config": saved})

	case path == "/autoevolve/ingest":
		if !v1Method(w, r, http.MethodPost) {
			return
		}
		var in autoevolve.Incident
		if !v1Decode(w, r, &in) {
			return
		}
		if strings.TrimSpace(in.Payload) == "" && strings.TrimSpace(in.Path) == "" && strings.TrimSpace(in.UserAgent) == "" {
			v1Error(w, 400, "请至少提供攻击载荷、绕过路径或异常 User-Agent")
			return
		}
		inc, created := s.autoEvolve.IngestIncident(in)
		if s.rt != nil && s.rt.Log() != nil {
			s.rt.Log().Write(audit.Event{Time: s.now(), Kind: "management", Action: "AUTOEVOLVE_LEARN", Msg: fmt.Sprintf("inc=%s kind=%s artifacts=%d", inc.ID, inc.Kind, len(created))})
		}
		v1JSON(w, 200, fmt.Sprintf("已完成自学习分析，生成 %d 项跨模块防御迭代产物", len(created)), map[string]any{
			"incident":  inc,
			"artifacts": created,
			"status":    s.autoEvolve.Status(),
		})

	case strings.HasPrefix(path, "/autoevolve/artifacts/"):
		if !v1Method(w, r, http.MethodPost) {
			return
		}
		rest := strings.TrimPrefix(path, "/autoevolve/artifacts/")
		parts := strings.Split(rest, "/")
		if len(parts) != 2 {
			v1Error(w, 404, "invalid artifact action path")
			return
		}
		id, act := parts[0], parts[1]
		var (
			art *autoevolve.Artifact
			err error
		)
		switch act {
		case "approve":
			art, err = s.autoEvolve.ApproveArtifact(id)
		case "reject":
			art, err = s.autoEvolve.RejectArtifact(id)
		case "rollback":
			art, err = s.autoEvolve.RollbackArtifact(id)
		default:
			v1Error(w, 404, "unknown artifact action")
			return
		}
		if err != nil {
			v1Error(w, 409, err.Error())
			return
		}
		if s.rt != nil && s.rt.Log() != nil {
			s.rt.Log().Write(audit.Event{Time: s.now(), Kind: "management", Action: "AUTOEVOLVE_" + strings.ToUpper(act), Msg: id})
		}
		v1JSON(w, 200, "防御迭代产物状态已更新", art)

	case path == "/autoevolve/rollback":
		if !v1Method(w, r, http.MethodPost) {
			return
		}
		var in struct {
			Generation uint64 `json:"generation"`
		}
		if !v1Decode(w, r, &in) {
			return
		}
		rec, err := s.autoEvolve.RollbackToGeneration(in.Generation)
		if err != nil {
			v1Error(w, 404, err.Error())
			return
		}
		if s.rt != nil && s.rt.Log() != nil {
			s.rt.Log().Write(audit.Event{Time: s.now(), Kind: "management", Action: "AUTOEVOLVE_ROLLBACK_GEN", Msg: fmt.Sprintf("target_gen=%d", in.Generation)})
		}
		v1JSON(w, 200, fmt.Sprintf("全防御自迭代引擎已回滚至代次 #%d", in.Generation), rec)

	default:
		v1Error(w, 404, "autoevolve endpoint not found")
	}
}

func (s *Server) v1ZeroDay(w http.ResponseWriter, r *http.Request, path string) {
	if s.zeroDay == nil {
		v1Error(w, 503, "zeroday shield unavailable")
		return
	}
	if path == "/zeroday/test" {
		if !v1Method(w, r, http.MethodPost) {
			return
		}
		var in struct {
			Method       string            `json:"method"`
			URI          string            `json:"uri"`
			ContentType  string            `json:"content_type"`
			Headers      map[string]string `json:"headers"`
			Body         string            `json:"body"`
			OutboundBody string            `json:"outbound_body"`
		}
		if !v1Decode(w, r, &in) {
			return
		}
		m := strings.ToUpper(strings.TrimSpace(in.Method))
		if m == "" {
			m = http.MethodPost
		}
		u := strings.TrimSpace(in.URI)
		if u == "" {
			u = "/"
		}
		if !strings.HasPrefix(u, "/") {
			u = "/" + u
		}
		testReq, err := http.NewRequest(m, "http://zeroday.local"+u, strings.NewReader(in.Body))
		if err != nil {
			v1Error(w, 400, "invalid test URI: "+err.Error())
			return
		}
		if in.ContentType != "" {
			testReq.Header.Set("Content-Type", in.ContentType)
		}
		for k, v := range in.Headers {
			if strings.TrimSpace(k) != "" {
				testReq.Header.Set(k, v)
			}
		}
		inVerdict := s.zeroDay.EvaluateInbound(testReq, []byte(in.Body))
		outVerdict := s.zeroDay.EvaluateOutbound([]byte(in.OutboundBody))
		v1JSON(w, 200, "ok", map[string]any{
			"inbound":  inVerdict,
			"outbound": outVerdict,
		})
		return
	}

	if !v1Method(w, r, http.MethodGet, http.MethodPut) {
		return
	}
	if r.Method == http.MethodGet {
		v1JSON(w, 200, "ok", map[string]any{
			"config": s.zeroDay.Config(),
			"stats":  s.zeroDay.Stats(),
		})
		return
	}
	var cfg zeroday.Config
	if !v1Decode(w, r, &cfg) {
		return
	}
	saved := s.zeroDay.SetConfig(cfg)
	if s.rt != nil && s.rt.Log() != nil {
		s.rt.Log().Write(audit.Event{Time: s.now(), Kind: "management", Action: "ZERODAY_CONFIG_UPDATE", Msg: fmt.Sprintf("enabled=%v mode=%s", saved.Enabled, saved.Mode)})
	}
	v1JSON(w, 200, "6 层无签名 0day 纵深免疫策略已实时生效", map[string]any{
		"config": saved,
		"stats":  s.zeroDay.Stats(),
	})
}

func (s *Server) v1SemanticSmart(w http.ResponseWriter, r *http.Request, path string) {
	learner := semantic.DefaultDailyLearner()
	engine := semantic.DefaultSmartEngine()
	switch path {
	case "/semantic/smart":
		if !v1Method(w, r, http.MethodGet) {
			return
		}
		v1JSON(w, 200, "ok", learner.Overview(s.now()))

	case "/semantic/smart/config":
		if !v1Method(w, r, http.MethodPut) {
			return
		}
		var cfg semantic.DailyLearnConfig
		if !v1Decode(w, r, &cfg) {
			return
		}
		saved := learner.SetConfig(cfg)
		if s.rt != nil && s.rt.Log() != nil {
			s.rt.Log().Write(audit.Event{
				Time:   s.now(),
				Kind:   "management",
				Action: "SMART_SEMANTIC_CONFIG_UPDATE",
				Msg:    fmt.Sprintf("enabled=%v schedule=%02d:%02d strict_today_only=%v zero_fp=%v", saved.Enabled, saved.DailyHour, saved.DailyMinute, saved.StrictTodayOnly, saved.RequireZeroBenignFP),
			})
		}
		v1JSON(w, 200, fmt.Sprintf("智能语义每日仅学当日样本策略已保存（每日 %02d:%02d 自动迭代）", saved.DailyHour, saved.DailyMinute), map[string]any{
			"config":   saved,
			"overview": learner.Overview(s.now()),
		})

	case "/semantic/smart/sample":
		if !v1Method(w, r, http.MethodPost) {
			return
		}
		var in struct {
			Payload    string `json:"payload"`
			Label      int    `json:"label"` // 1=attack/bypass, 0=benign/fp
			AttackType string `json:"attack_type"`
			Source     string `json:"source"`
			SiteID     string `json:"site_id"`
			DateBucket string `json:"date_bucket"`
		}
		if !v1Decode(w, r, &in) {
			return
		}
		if strings.TrimSpace(in.Payload) == "" {
			v1Error(w, 400, "payload 不能为空")
			return
		}
		if in.Label != 0 && in.Label != 1 {
			in.Label = 1
		}
		if strings.TrimSpace(in.Source) == "" {
			in.Source = "operator"
		}
		if strings.TrimSpace(in.AttackType) == "" {
			if in.Label == 0 {
				in.AttackType = "benign"
			} else {
				in.AttackType = "sqli"
			}
		}
		rec, added := learner.RecordSample(semantic.DailySample{
			DateBucket: strings.TrimSpace(in.DateBucket),
			Payload:    in.Payload,
			Label:      in.Label,
			AttackType: in.AttackType,
			Source:     in.Source,
			SiteID:     in.SiteID,
			OccurredAt: s.now(),
		})
		msg := fmt.Sprintf("已收录至 %s 样本桶（将在当日学习周期内由 AI 自动迭代吸收）", rec.DateBucket)
		if !added {
			msg = fmt.Sprintf("%s 样本桶中已存在相同去重指纹样本", rec.DateBucket)
		}
		v1JSON(w, 200, msg, map[string]any{
			"sample":   rec,
			"added":    added,
			"overview": learner.Overview(s.now()),
		})

	case "/semantic/smart/train-today":
		if !v1Method(w, r, http.MethodPost) {
			return
		}
		var in struct {
			Trigger string `json:"trigger"`
		}
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in)
		trigger := strings.TrimSpace(in.Trigger)
		if trigger == "" {
			trigger = "manual"
		}
		rec := learner.LearnToday(r.Context(), s.now(), trigger)
		if s.rt != nil && s.rt.Log() != nil {
			s.rt.Log().Write(audit.Event{
				Time:   s.now(),
				Kind:   "management",
				Action: "SMART_SEMANTIC_DAILY_LEARN",
				Msg:    fmt.Sprintf("date=%s status=%s today=%d skipped_other_days=%d gen=%d->%d", rec.DateBucket, rec.Status, rec.TodayTotalSamples, rec.SkippedNonTodaySamples, rec.PrevGeneration, rec.NewGeneration),
			})
		}
		v1JSON(w, 200, rec.Summary, map[string]any{
			"run":      rec,
			"overview": learner.Overview(s.now()),
		})

	case "/semantic/smart/rollback":
		if !v1Method(w, r, http.MethodPost) {
			return
		}
		var in struct {
			Generation uint64 `json:"generation"`
		}
		if !v1Decode(w, r, &in) {
			return
		}
		if _, err := learner.RollbackToGeneration(in.Generation); err != nil {
			v1Error(w, 404, err.Error())
			return
		}
		if s.rt != nil && s.rt.Log() != nil {
			s.rt.Log().Write(audit.Event{
				Time:   s.now(),
				Kind:   "management",
				Action: "SMART_SEMANTIC_ROLLBACK",
				Msg:    fmt.Sprintf("target_gen=%d", in.Generation),
			})
		}
		v1JSON(w, 200, fmt.Sprintf("智能语义模型已原子回滚至代际 Gen #%d", in.Generation), learner.Overview(s.now()))

	case "/semantic/smart/inspect":
		if !v1Method(w, r, http.MethodPost) {
			return
		}
		var in struct {
			Payload string `json:"payload"`
		}
		if !v1Decode(w, r, &in) {
			return
		}
		verdict := engine.Inspect(in.Payload)
		v1JSON(w, 200, "ok", verdict)

	case "/semantic/smart/feeds":
		if !v1Method(w, r, http.MethodGet, http.MethodPut) {
			return
		}
		syncer := semantic.DefaultCorpusSyncer()
		if r.Method == http.MethodGet {
			v1JSON(w, 200, "ok", syncer.Overview())
			return
		}
		var cfg semantic.CorpusSyncConfig
		if !v1Decode(w, r, &cfg) {
			return
		}
		if len(cfg.Feeds) > 64 {
			v1Error(w, 400, "单个实例最多配置 64 个标本同步源")
			return
		}
		if mb := strings.TrimSpace(cfg.CustomMirrorBase); mb != "" && !strings.HasPrefix(strings.ToLower(mb), "https://") {
			v1Error(w, 400, "企业私有镜像站前缀必须以安全的 https:// 开头")
			return
		}
		saved := syncer.SetConfig(cfg)
		if s.rt != nil && s.rt.Log() != nil {
			s.rt.Log().Write(audit.Event{
				Time:   s.now(),
				Kind:   "management",
				Action: "SMART_SEMANTIC_FEEDS_UPDATE",
				Msg:    fmt.Sprintf("auto_sync=%v schedule=%02d:%02d ai_augment=%v feeds=%d", saved.AutoSyncEnabled, saved.SyncHour, saved.SyncMinute, saved.AIAugmentEnabled, len(saved.Feeds)),
			})
		}
		v1JSON(w, 200, fmt.Sprintf("全球语义标本库每日自动更新策略已保存（每日 %02d:%02d 自动同步）", saved.SyncHour, saved.SyncMinute), map[string]any{
			"corpus_sync": syncer.Overview(),
			"overview":    learner.Overview(s.now()),
		})

	case "/semantic/smart/sync-now":
		if !v1Method(w, r, http.MethodPost) {
			return
		}
		var in struct {
			AutoTrain *bool `json:"auto_train"`
		}
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in)
		autoTrain := true
		if in.AutoTrain != nil {
			autoTrain = *in.AutoTrain
		}
		syncer := semantic.DefaultCorpusSyncer()
		rec := syncer.SyncNow(r.Context(), s.now(), "manual", autoTrain)
		if s.rt != nil && s.rt.Log() != nil {
			s.rt.Log().Write(audit.Event{
				Time:   s.now(),
				Kind:   "management",
				Action: "SMART_SEMANTIC_CORPUS_SYNC",
				Msg:    fmt.Sprintf("date=%s ok=%d/%d added=%d aug=%d gen=%d", rec.DateBucket, rec.SourcesSucceeded, rec.SourcesAttempted, rec.AddedToday, rec.AugmentedCount, rec.NewGeneration),
			})
		}
		v1JSON(w, 200, rec.Summary, map[string]any{
			"sync_run": rec,
			"overview": learner.Overview(s.now()),
		})

	default:
		v1Error(w, 404, "smart semantic endpoint not found")
	}
}
