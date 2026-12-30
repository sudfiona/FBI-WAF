package site

import (
	"context"
	"fbiwaf/internal/cc"
	"fbiwaf/internal/fusion"
	"fbiwaf/internal/semantic"
	"fbiwaf/internal/tx"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

func (r *Runtime) initFusion() {
	_ = r.fusion.Register(fusion.ModuleSemanticEngine, r.detectSemantic, fusion.ModuleOptions{Timeout: 25 * time.Millisecond, MaxConcurrent: 8})
}

func (r *Runtime) enforces(s *Site) bool {
	mode := s.Cfg.Mode
	if mode == "" {
		mode = r.Config().Mode
	}
	return strings.EqualFold(string(mode), "block") && !r.Config().Rules.AuditOnly && s.Cfg.RunMode != "mirror" && (s.Cfg.Fusion == nil || !r.fusion.Policy(s.Cfg.ID).ObserveOnly)
}

func fusionContext(s *Site, t *tx.Transaction) fusion.HTTPContext {
	h := fusion.HTTPContext{TraceID: t.ID, SiteID: s.Cfg.ID, TenantID: effectiveTenant(s.Cfg.TenantID), ClientIP: t.RemoteIP.String(), ClientPort: t.RemotePort, Method: t.Method, URI: t.RequestURI, RawPath: t.Path, RawBody: append([]byte(nil), t.Body...), IsMirrorTraffic: s.Cfg.RunMode == "mirror", IsHTTPS: t.Scheme == "https", Headers: map[string]string{}, DecodedParams: map[string]string{}, UserAgent: t.Header.Get("User-Agent")}
	h.BodyTruncated = t.BodyCut
	for k, v := range t.Header {
		h.Headers[k] = strings.Join(v, ", ")
	}
	for _, p := range t.Args.All {
		h.DecodedParams[p.Name] = p.Value
	}
	return h
}

func (r *Runtime) fusionPolicy(s *Site, enforce bool) fusion.Policy {
	p := r.fusion.Policy(s.Cfg.ID)
	p.ObserveOnly = p.ObserveOnly || !enforce || r.Config().Rules.AuditOnly
	p.GlobalWhitelistIP = append(p.GlobalWhitelistIP, r.Config().ACL.IPWhitelist...)
	p.GlobalWhitelistIP = append(p.GlobalWhitelistIP, s.Cfg.Whitelist...)
	return p
}

// FusionPolicy returns the same site-aware snapshot used by the gateway.
func (r *Runtime) FusionPolicy(siteID string) fusion.Policy {
	for _, s := range r.Sites() {
		if s.Cfg.ID == siteID {
			return r.fusionPolicy(s, r.enforces(s))
		}
	}
	return r.fusion.Policy(siteID)
}

func fusionWhitelisted(h fusion.HTTPContext, p fusion.Policy) bool {
	ip, _ := netip.ParseAddr(h.ClientIP)
	if containsIP(p.GlobalWhitelistIP, ip) {
		return true
	}
	for _, v := range p.SiteWhitelistPath {
		if v == h.RawPath {
			return true
		}
	}
	return false
}

func findingsResults(t *tx.Transaction) []fusion.Result {
	groups := map[fusion.Source]*fusion.Result{}
	for _, f := range t.Finds {
		src := fusion.ModuleRuleEngine
		if isCMS(f.File, strings.Join(f.Tags, " ")) {
			src = fusion.ModuleCMSHarden
		}
		if f.Score <= 0 {
			continue
		}
		c := .8
		if f.Score >= 5 {
			c = .92
		}
		if f.Score >= 8 {
			c = .95
		}
		g := groups[src]
		if g == nil {
			g = &fusion.Result{TraceID: t.ID, Source: src, Verdict: fusion.Observe, RiskLevel: fusion.RiskHigh}
			groups[src] = g
		}
		if c > g.Confidence {
			g.Confidence = c
		}
		g.Evidences = append(g.Evidences, fusion.Evidence{Source: src, AttackType: f.Type, Confidence: c, Reason: f.Message, PayloadSnippet: f.Evidence, Extra: map[string]string{"rule_id": f.RuleID}})
	}
	var out []fusion.Result
	for _, g := range groups {
		out = append(out, *g)
	}
	return out
}

func (r *Runtime) serveFusion(w http.ResponseWriter, req *http.Request, s *Site, t *tx.Transaction, finish func(int, string), start time.Time, enforce bool, mode string) {
	h := fusionContext(s, t)
	req = req.WithContext(context.WithValue(req.Context(), fusionTenantKey{}, h.TenantID))
	p := r.fusionPolicy(s, enforce)
	if p.DecisionProfile == fusion.DecisionProfileNormalizedV1 {
		t.SetTX("decision_profile", p.DecisionProfile)
		t.SetTX("decision_tenant_id", effectiveTenant(s.Cfg.TenantID))
		rw := &decisionResponseWriter{ResponseWriter: w, transaction: t}
		r.serveNormalizedFusion(rw, req, s, t, finish, start, enforce, mode, h, p)
		return
	}
	req = req.WithContext(context.WithValue(req.Context(), fusionPolicyKey{}, p))
	if mode == "off" || fusionWhitelisted(h, p) {
		if s.Cfg.RunMode == "mirror" {
			w.WriteHeader(http.StatusNoContent)
			finish(http.StatusNoContent, "pass")
			return
		}
		t.SetTX("fusion_bypass", "1")
		r.forward(w, req, s, t, false, finish, start)
		return
	}
	var results []fusion.Result
	var ruleDiagnostic string
	// 17C.10 IP groups / JA4, 17C.8 custom rules / penalties, and 17C.7 site auth in fusion path.
	fusionEnforce := enforce && !p.ObserveOnly
	if handled, whitelisted := r.evaluateIPGroupsAndJA4(w, req, s, t, fusionEnforce, finish); handled {
		return
	} else if whitelisted {
		if s.Cfg.RunMode == "mirror" {
			w.WriteHeader(http.StatusNoContent)
			finish(http.StatusNoContent, "pass")
			return
		}
		t.SetTX("fusion_bypass", "1")
		r.forward(w, req, s, t, false, finish, start)
		return
	}
	if handled, whitelisted := r.evaluateCustomRules(w, req, s, t, fusionEnforce, finish); handled {
		return
	} else if whitelisted {
		if s.Cfg.RunMode == "mirror" {
			w.WriteHeader(http.StatusNoContent)
			finish(http.StatusNoContent, "pass")
			return
		}
		t.SetTX("fusion_bypass", "1")
		r.forward(w, req, s, t, false, finish, start)
		return
	}
	if r.evaluateSiteAuth(w, req, s, t, fusionEnforce, finish) {
		return
	}
	if r.evaluateUnifiedGuards(w, req, s, t, fusionEnforce, finish) {
		return
	}
	// 17C.3 advanced rate limit & 17C.4 replay protection in fusion path.
	if enforce && !p.ObserveOnly && p.EnableBotCC {
		if rlDec := r.evaluateRateLimit(req, s, t); rlDec.Action != cc.RateActionAllow {
			if r.applyRateLimitAction(w, req, s, t, rlDec, enforce, finish) {
				return
			}
		}
		if rpRes := r.evaluateReplay(req, s, t); rpRes.Action == "challenge" {
			t.Msg = "replay_protection: " + rpRes.Reason
			r.serveChallengePage(w, req, t)
			finish(http.StatusTooManyRequests, "challenge")
			return
		}
	}
	if enforce && !p.ObserveOnly && p.EnableBotCC && s.Cfg.CC.Enabled && s.ccm != nil {
		if v := s.ccm.CheckClient(t.RemoteIP, req.UserAgent(), ccScope(s, req.Host), cookieValue(req, "fbiwaf_cc"), s.Cfg.CC.Challenge); v == cc.Ban || v == cc.Limit {
			if v == cc.Limit && s.Cfg.CC.Challenge && enforce && !p.ObserveOnly {
				r.serveChallengePage(w, req, t)
				finish(http.StatusTooManyRequests, "challenge")
				return
			}
			results = append(results, fusion.Result{TraceID: t.ID, Source: fusion.ModuleBotCC, Verdict: fusion.Block, RiskLevel: fusion.RiskHigh, Confidence: 1, Evidences: []fusion.Evidence{{Source: fusion.ModuleBotCC, AttackType: "rate_limit", Confidence: 1, Reason: "request rate limit exceeded"}}})
		}
	}
	if st, msg := r.accessControl(s, t); st != 0 {
		results = append(results, fusion.Result{TraceID: t.ID, Source: fusion.ModuleGateway, Verdict: fusion.Block, RiskLevel: fusion.RiskHigh, Confidence: 1, Evidences: []fusion.Evidence{{Source: fusion.ModuleGateway, AttackType: "access_control", Confidence: 1, Reason: msg}}})
	}
	hotlink := p.EnableCMSHarden && s.hotlinkDenied(req)
	if hotlink {
		results = append(results, hotlinkResult(t))
		// A resource-sharing restriction is not evidence of a malicious client.
		// Do not invoke expensive inference or create an IP ban for this request.
		p.AutoBanTTLSec = 0
		p.EnableSemantic = false
	}
	if !hotlink && (p.EnableRuleEngine || p.EnableCMSHarden) {
		include := func(file, tags string) bool {
			cms := isCMS(file, tags)
			return (cms && p.EnableCMSHarden) || (!cms && p.EnableRuleEngine)
		}
		before := len(t.Finds)
		func() {
			defer func() {
				if recovered := recover(); recovered != nil {
					// A partial rule match is untrusted after panic: discard only this
					// detector's findings, preserving independent gateway/CC signals.
					t.DiscardFindingsFrom(before)
					ruleDiagnostic = fmt.Sprintf("rule_engine_error: %T", recovered)
				}
			}()
			if p.EnableRuleEngine || p.EnableCMSHarden {
				for _, f := range semantic.CheckProtocol(req.Header, t.Method, t.RequestURI, t.Host) {
					t.AddFinding(tx.Finding{Phase: 1, RuleID: "protocol/" + f.Type, Type: f.Type, Score: f.Score, Severity: f.Severity, Message: f.Msg, Evidence: f.Evidence, File: "protocol"})
				}
				if evid, ok := semantic.SmugglingBody(len(req.TransferEncoding) > 0, t.Body); ok {
					t.AddFinding(tx.Finding{Phase: 1, RuleID: "protocol/smuggling-body", Type: "protocol", Score: 10, Severity: "CRITICAL", Message: "请求体携带第二个 HTTP 请求行（请求走私）", Variable: "request_body", Evidence: evid, File: "protocol"})
				}
			}
			detect := r.ruleDetect
			if detect == nil {
				detect = r.requestRules(req).Detect
			}
			detect(t, 1, include)
			detect(t, 2, include)
		}()
		results = append(results, findingsResults(t)...)
	}
	f := r.fusion.DetectWithPolicy(req.Context(), h, p, results)
	if ruleDiagnostic != "" {
		f.Diagnostics = append(f.Diagnostics, ruleDiagnostic)
	}
	t.SetTX("fusion_verdict", f.Verdict.String())
	t.SetTX("fusion_diagnostics", strings.Join(f.Diagnostics, ";"))
	t.Action = ""
	t.Status = 0
	if s.Cfg.RunMode == "mirror" {
		w.WriteHeader(http.StatusNoContent)
		finish(http.StatusNoContent, "observe")
		return
	}
	if f.Verdict == fusion.Block && enforce {
		t.Msg = f.BlockReason
		t.Status = http.StatusForbidden
		finish(t.Status, "deny")
		r.blockResponse(w, req, s, t.Status, t.Msg)
		return
	}
	r.forward(w, req, s, t, p.EnableResponseDetect, finish, start)
}

func isCMS(file, tags string) bool {
	v := strings.ToLower(file + " " + tags)
	return strings.Contains(v, "cms") || strings.Contains(v, "webshell")
}

func (r *Runtime) fusionResponse(req *http.Request, s *Site, t *tx.Transaction, body []byte) []byte {
	p := r.fusionPolicy(s, r.enforces(s))
	if snap, ok := req.Context().Value(fusionPolicyKey{}).(fusion.Policy); ok {
		p = snap
	}
	if !p.EnableResponseDetect || t.GetTX("fusion_bypass") == "1" {
		return body
	}
	if enc := t.Resp.Header.Get("Content-Encoding"); enc != "" && enc != "identity" {
		t.SetTX("response_diagnostic", "compressed_response_scan_skipped")
		return body
	}
	ct := strings.ToLower(t.Resp.ContentType)
	if !strings.Contains(ct, "text/") && !strings.Contains(ct, "json") && !strings.Contains(ct, "xml") && !strings.Contains(ct, "javascript") {
		return body
	}
	scan := fusion.ScanResponse(fusion.HTTPResponseContext{TraceID: t.ID, SiteID: s.Cfg.ID, StatusCode: t.Resp.Status, Body: body, EnableMaskSensitive: true})
	if len(scan.Evidences) > 0 {
		r.fusion.RecordResponse(fusionResponseContext(req, s, t), scan.Evidences, "")
	}
	if p.ObserveOnly || s.Cfg.RunMode == "mirror" {
		return body
	}
	return scan.MaskedBody
}

type fusionPolicyKey struct{}
type fusionTenantKey struct{}

func fusionResponseContext(req *http.Request, s *Site, t *tx.Transaction) fusion.HTTPContext {
	h := fusionContext(s, t)
	if tenant, ok := req.Context().Value(fusionTenantKey{}).(string); ok {
		h.TenantID = tenant
	}
	return h
}
