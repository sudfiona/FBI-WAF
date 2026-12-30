package site

import (
	"bytes"
	"context"
	"crypto/tls"
	"fbiwaf/internal/config"
	"fbiwaf/internal/fusion"
	"fbiwaf/internal/tx"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
)

// DetectFusion executes the same configured rules and module scheduler for an
// authenticated internal RPC request. It never sends traffic to an upstream.
// MatchRulesFusion evaluates only the configured rule and CMS detectors.
func (r *Runtime) MatchRulesFusion(h fusion.HTTPContext) fusion.Result {
	if h.TraceID == "" {
		h.TraceID = tx.NewID()
	}
	p := r.FusionPolicy(h.SiteID)
	if p.DecisionProfile == fusion.DecisionProfileNormalizedV1 {
		return r.matchNormalizedRules(h, p)
	}
	req, err := fusionRequest(h)
	if err != nil {
		return fusion.Result{TraceID: h.TraceID, Source: fusion.ModuleRuleEngine, Verdict: fusion.Allow}
	}
	tr := tx.New()
	tr.ID = h.TraceID
	if tr.Populate(req, h.SiteID, "", nil, 8<<20) != nil {
		return fusion.Result{TraceID: h.TraceID, Source: fusion.ModuleRuleEngine, Verdict: fusion.Allow}
	}
	tr.RemoteIP, _ = netip.ParseAddr(h.ClientIP)
	diagnostic := r.detectFusionRules(tr, p)
	results := findingsResults(tr)
	out := fusion.Result{TraceID: h.TraceID, Source: fusion.ModuleRuleEngine, Verdict: fusion.Allow}
	if diagnostic != "" {
		out.Diagnostics = append(out.Diagnostics, diagnostic)
	}
	for _, v := range results {
		if v.Source != fusion.ModuleRuleEngine && v.Source != fusion.ModuleCMSHarden {
			continue
		}
		out.Evidences = append(out.Evidences, v.Evidences...)
		if v.Confidence > out.Confidence {
			out.Confidence = v.Confidence
		}
		if v.RiskLevel > out.RiskLevel {
			out.RiskLevel = v.RiskLevel
		}
		if v.Confidence > 0 {
			out.Verdict = fusion.Observe
		}
	}
	return out
}

func (r *Runtime) DetectFusion(ctx context.Context, h fusion.HTTPContext) fusion.FinalVerdict {
	// Bind ownership at this trusted request ingress; a caller-supplied tenant
	// cannot relabel a site's evidence. Unknown sites retain unknown ownership.
	h.TenantID = ""
	p := r.fusion.Policy(h.SiteID)
	var matchedSite *Site
	for _, s := range r.Sites() {
		if s.Cfg.ID == h.SiteID {
			matchedSite = s
			h.TenantID = effectiveTenant(s.Cfg.TenantID)
			p = r.fusionPolicy(s, r.enforces(s))
			h.IsMirrorTraffic = h.IsMirrorTraffic || s.Cfg.RunMode == "mirror"
			break
		}
	}
	if h.TraceID == "" {
		h.TraceID = tx.NewID()
	}
	if p.DecisionProfile == fusion.DecisionProfileNormalizedV1 {
		return r.detectNormalizedFusion(ctx, h, matchedSite, p)
	}
	if fusionWhitelisted(h, p) {
		return r.fusion.DetectWithPolicy(ctx, h, p, nil)
	}
	req, err := fusionRequest(h)
	if err != nil {
		return fusion.FinalVerdict{TraceID: h.TraceID, SiteID: h.SiteID, Verdict: fusion.Allow, Diagnostics: []string{"invalid_http_context"}}
	}
	tr := tx.New()
	tr.ID = h.TraceID
	if err := tr.Populate(req, h.SiteID, "", nil, 8<<20); err != nil {
		return fusion.FinalVerdict{TraceID: h.TraceID, SiteID: h.SiteID, Verdict: fusion.Allow, Diagnostics: []string{"invalid_http_context"}}
	}
	tr.RemoteIP, _ = netip.ParseAddr(h.ClientIP)
	if matchedSite != nil && matchedSite.Cfg.Mode != config.ModeOff && (matchedSite.Cfg.Mode != "" || r.Config().Mode != config.ModeOff) && p.EnableCMSHarden && matchedSite.hotlinkDenied(req) {
		p.AutoBanTTLSec = 0
		p.EnableSemantic = false
		return r.fusion.DetectWithPolicy(ctx, h, p, []fusion.Result{hotlinkResult(tr)})
	}
	diagnostic := r.detectFusionRules(tr, p)
	f := r.fusion.DetectWithPolicy(ctx, h, p, findingsResults(tr))
	if diagnostic != "" {
		f.Diagnostics = append(f.Diagnostics, diagnostic)
	}
	return f
}

// fusionRequest restores the net/http fields consumed by tx.Populate. Headers
// have already been validated at the RPC boundary, including casing collisions.
func fusionRequest(h fusion.HTTPContext) (*http.Request, error) {
	u, err := url.ParseRequestURI(h.URI)
	if err != nil {
		return nil, err
	}
	req := &http.Request{Method: h.Method, URL: u, RequestURI: h.URI, Header: http.Header{}, Body: http.NoBody, Proto: "HTTP/1.1"}
	for k, v := range h.Headers {
		req.Header.Set(k, v)
	}
	// A supplied Cookie header remains authoritative. The RPC boundary rejects
	// inconsistent duplicate representations; never merge map values into it.
	// With map-only input, restore Cookie headers so both tx.Populate and named
	// REQUEST_COOKIES rules inspect the same values as gateway requests.
	cookieNames := make([]string, 0, len(h.Cookies))
	for name, value := range h.Cookies {
		cookie := &http.Cookie{Name: name, Value: value}
		if err := cookie.Valid(); err != nil {
			return nil, fmt.Errorf("invalid HTTP context cookie")
		}
		cookieNames = append(cookieNames, name)
	}
	if _, present := req.Header["Cookie"]; !present {
		sort.Strings(cookieNames)
		for _, name := range cookieNames {
			cookie := &http.Cookie{Name: name, Value: h.Cookies[name]}
			req.Header.Add("Cookie", cookie.String())
		}
	}
	// Match net/http's inbound authority precedence: absolute-form request
	// targets override Host headers. Origin-form falls back to the canonicalized
	// header so lowercase probe headers work too.
	req.Host = u.Host
	if req.Host == "" {
		req.Host = req.Header.Get("Host")
	}
	if h.IsHTTPS {
		req.TLS = &tls.ConnectionState{}
	}
	if len(h.RawBody) > 0 {
		req.Body = io.NopCloser(bytes.NewReader(h.RawBody))
	}
	port := h.ClientPort
	if port == "" {
		port = "0"
	}
	req.RemoteAddr = net.JoinHostPort(h.ClientIP, port)
	return req, nil
}

func (r *Runtime) detectFusionRules(tr *tx.Transaction, p fusion.Policy) (diagnostic string) {
	if !p.EnableRuleEngine && !p.EnableCMSHarden {
		return ""
	}
	before := len(tr.Finds)
	defer func() {
		if recovered := recover(); recovered != nil {
			tr.DiscardFindingsFrom(before)
			diagnostic = fmt.Sprintf("rule_engine_error: %T", recovered)
		}
	}()
	include := func(file, tags string) bool {
		cms := isCMS(file, tags)
		return cms && p.EnableCMSHarden || !cms && p.EnableRuleEngine
	}
	detect := r.ruleDetect
	if detect == nil {
		detect = r.engine.Snapshot().Detect
	}
	detect(tr, 1, include)
	detect(tr, 2, include)
	return ""
}
