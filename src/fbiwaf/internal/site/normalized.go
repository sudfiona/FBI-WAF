package site

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"fbiwaf/internal/cc"
	"fbiwaf/internal/config"
	"fbiwaf/internal/fusion"
	"fbiwaf/internal/semantic"
	"fbiwaf/internal/tx"
)

// Scores express bounded threat strength; confidence expresses evidence certainty.
// The existing anomaly-score scale reaches its maximum at ten points.
func normalizedFindingScore(score int) float64 { return min(1, max(0, float64(score)/10)) }

func normalizedClean(trace string, src fusion.Source) fusion.Result {
	return fusion.Result{TraceID: trace, Source: src, Status: fusion.ModuleSuccess, Verdict: fusion.Allow, RiskLevel: fusion.RiskInfo, Confidence: 1}
}

func normalizedFindingResult(trace string, src fusion.Source, findings []tx.Finding) fusion.Result {
	out := normalizedClean(trace, src)
	for _, f := range findings {
		if f.Score <= 0 || (isCMS(f.File, strings.Join(f.Tags, " ")) != (src == fusion.ModuleCMSHarden)) {
			continue
		}
		c := .8
		if f.Score >= 5 {
			c = .92
		}
		if f.Score >= 8 {
			c = .95
		}
		if len(out.Evidences) == 0 {
			out.Confidence = 0
		}
		out.Verdict, out.RiskLevel = fusion.Observe, fusion.RiskHigh
		out.Score, out.Confidence = max(out.Score, normalizedFindingScore(f.Score)), max(out.Confidence, c)
		severe := strings.EqualFold(f.Severity, "high") || strings.EqualFold(f.Severity, "critical")
		if severe && f.Score >= 5 {
			out.CriticalConfirmed = true
		}
		if strings.EqualFold(f.Severity, "critical") {
			out.RiskLevel = fusion.RiskCritical
		}
		attack, reason := f.Type, f.Message
		if attack == "" {
			attack = "rule_match"
		}
		if reason == "" {
			reason = "configured rule matched"
		}
		out.Evidences = append(out.Evidences, fusion.Evidence{Source: src, Position: f.Variable, AttackType: attack, Confidence: c, Reason: reason, PayloadSnippet: f.Evidence, Extra: map[string]string{"rule_id": f.RuleID}})
	}
	return out
}

// One pinned rule view and shared transaction preserve cross-phase rule state;
// the two logical module outcomes remain separate, including successful no-hits.
func (r *Runtime) normalizedRules(req *http.Request, tr *tx.Transaction, p fusion.Policy) (out []fusion.Result) {
	before := len(tr.Finds)
	status, diagnostic := fusion.ModuleSuccess, ""
	func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				tr.DiscardFindingsFrom(before)
				status = fusion.ModuleError
				diagnostic = fmt.Sprintf("rule_engine_error: %T", recovered)
			}
		}()
		if !p.EnableRuleEngine && !p.EnableCMSHarden {
			return
		}
		if tr.RuleEngineOff {
			status = fusion.ModuleSkipped
			return
		}
		if p.EnableRuleEngine {
			for _, f := range semantic.CheckProtocol(req.Header, tr.Method, tr.RequestURI, tr.Host) {
				tr.AddFinding(tx.Finding{Phase: 1, RuleID: "protocol/" + f.Type, Type: f.Type, Score: f.Score, Severity: f.Severity, Message: f.Msg, Evidence: f.Evidence, File: "protocol"})
			}
			if evid, ok := semantic.SmugglingBody(len(req.TransferEncoding) > 0, tr.Body); ok {
				tr.AddFinding(tx.Finding{Phase: 1, RuleID: "protocol/smuggling-body", Type: "protocol", Score: 10, Severity: "CRITICAL", Message: "request body contains a second HTTP request line", Evidence: evid, File: "protocol"})
			}
		}
		include := func(file, tags string) bool {
			cms := isCMS(file, tags)
			return cms && p.EnableCMSHarden || !cms && p.EnableRuleEngine
		}
		detect := r.ruleDetect
		if detect == nil {
			detect = r.requestRules(req).Detect
		}
		detect(tr, 1, include)
		detect(tr, 2, include)
		if tr.RuleEngineOff {
			status = fusion.ModuleSkipped
			tr.DiscardFindingsFrom(before)
		}
	}()
	for _, src := range []fusion.Source{fusion.ModuleRuleEngine, fusion.ModuleCMSHarden} {
		result := normalizedClean(tr.ID, src)
		if !p.Enabled(src) {
			result.Status = fusion.ModuleSkipped
		} else if status != fusion.ModuleSuccess {
			result.Status = status
			if diagnostic != "" {
				result.Diagnostics = []string{diagnostic}
			}
		} else {
			result = normalizedFindingResult(tr.ID, src, tr.Finds[before:])
		}
		out = append(out, result)
	}
	return out
}

// All precomputed signals reach the same merger before any response or ban.
func (r *Runtime) normalizedSignals(req *http.Request, s *Site, tr *tx.Transaction, p *fusion.Policy) []fusion.Result {
	out := []fusion.Result{}
	gateway := normalizedClean(tr.ID, fusion.ModuleGateway)
	if s != nil {
		if st, msg := r.accessControl(s, tr); st != 0 {
			// An ACL rejection only denies this request. A spoofable UA/path or
			// one disallowed method is not evidence for a site-wide IP ban.
			*p = p.Clone()
			p.AutoBanTTLSec = 0
			gateway.Verdict, gateway.RiskLevel, gateway.Score, gateway.CriticalConfirmed = fusion.Block, fusion.RiskHigh, 1, true
			gateway.Evidences = []fusion.Evidence{{Source: fusion.ModuleGateway, AttackType: "access_control", Confidence: 1, Reason: msg}}
		}
	}
	out = append(out, gateway)
	bot := normalizedClean(tr.ID, fusion.ModuleBotCC)
	hasBotSource := s != nil && ((s.Cfg.CC.Enabled && s.ccm != nil) || (s.rl != nil && s.rl.Enabled()) || (s.replay != nil && s.replay.Enabled()))
	if !p.EnableBotCC || !hasBotSource {
		bot.Status = fusion.ModuleSkipped
	} else {
		if s.Cfg.CC.Enabled && s.ccm != nil {
			v := s.ccm.ObserveClient(tr.RemoteIP, req.UserAgent(), ccScope(s, req.Host), cookieValue(req, "fbiwaf_cc"), s.Cfg.CC.Challenge)
			if v == cc.Limit || v == cc.Ban {
				bot.Verdict, bot.RiskLevel, bot.Score = fusion.Observe, fusion.RiskHigh, 1
				bot.Evidences = append(bot.Evidences, fusion.Evidence{Source: fusion.ModuleBotCC, AttackType: "rate_limit", Confidence: 1, Reason: "request rate limit exceeded"})
			}
		}
		if rlDec := r.evaluateRateLimit(req, s, tr); rlDec.Action != cc.RateActionAllow && rlDec.Action != cc.RateActionObserve {
			bot.Verdict, bot.RiskLevel, bot.Score = fusion.Observe, fusion.RiskHigh, 1
			if rlDec.Action == cc.RateActionBan || rlDec.Action == cc.RateActionBlock {
				bot.CriticalConfirmed = true
			}
			bot.Evidences = append(bot.Evidences, fusion.Evidence{Source: fusion.ModuleBotCC, AttackType: "rate_limit", Confidence: 0.95, Reason: rlDec.Detail})
		}
		if rpRes := r.evaluateReplay(req, s, tr); rpRes.Action == "challenge" {
			bot.Verdict, bot.RiskLevel = fusion.Observe, fusion.RiskHigh
			if bot.Score < 0.7 {
				bot.Score = 0.7
			}
			bot.Evidences = append(bot.Evidences, fusion.Evidence{Source: fusion.ModuleBotCC, AttackType: "replay_suspect", Confidence: 0.85, Reason: rpRes.Reason})
		}
	}
	out = append(out, bot)
	out = append(out, r.normalizedRules(req, tr, *p)...)
	if s != nil && p.EnableCMSHarden && s.hotlinkDenied(req) {
		// Resource access restrictions are not grounds for automatic IP bans.
		*p = p.Clone()
		p.AutoBanTTLSec = 0
		hit := hotlinkResult(tr)
		hit.Status, hit.Score, hit.CriticalConfirmed = fusion.ModuleSuccess, 1, true
		for i := range out {
			if out[i].Source == fusion.ModuleCMSHarden {
				// Merge into the module once: clean+hit duplicates would imply conflict.
				prior := out[i]
				hit.Evidences = append(prior.Evidences, hit.Evidences...)
				if prior.Status != fusion.ModuleSuccess {
					hit.Status = prior.Status
				}
				out[i] = hit
			}
		}
	}
	return out
}

func normalizedBypass(h fusion.HTTPContext, reason string) fusion.FinalVerdict {
	return fusion.FinalVerdict{TraceID: h.TraceID, SiteID: h.SiteID, Verdict: fusion.Allow, RiskLevel: fusion.RiskInfo, BlockReason: reason}
}

func (r *Runtime) serveNormalizedFusion(w http.ResponseWriter, req *http.Request, s *Site, tr *tx.Transaction, finish func(int, string), start time.Time, enforce bool, mode string, h fusion.HTTPContext, p fusion.Policy) {
	bypass := mode == "off" || fusionWhitelisted(h, p)
	var f fusion.FinalVerdict
	if bypass {
		reason := "IP_WHITELIST"
		if mode == "off" {
			reason = "POLICY_SKIP"
		}
		f = normalizedBypass(h, reason)
	} else {
		signals := r.normalizedSignals(req, s, tr, &p)
		f = r.fusion.DetectWithPolicy(req.Context(), h, p, signals)
	}
	req = req.WithContext(context.WithValue(req.Context(), fusionPolicyKey{}, p))
	r.setDecisionEvidence(tr, p, f)
	if r.enforceEvidenceAvailability(w, req, s, tr, finish) {
		return
	}
	if tr.GetTX("decision_evidence_status") != "UNAVAILABLE" {
		r.fusion.CommitFinalBan(h, p, f)
	}
	tr.SetTX("fusion_verdict", f.Verdict.String())
	tr.SetTX("fusion_diagnostics", strings.Join(f.Diagnostics, ";"))
	tr.Action, tr.Status = "", 0
	if s.Cfg.RunMode == "mirror" {
		w.WriteHeader(http.StatusNoContent)
		finish(http.StatusNoContent, "observe")
		return
	}
	if f.Verdict == fusion.Block && enforce {
		tr.Msg, tr.Status = f.BlockReason, http.StatusForbidden
		r.blockResponse(w, req, s, tr.Status, tr.Msg)
		finish(tr.Status, "deny")
		return
	}
	if bypass {
		tr.SetTX("fusion_bypass", "1")
	}
	// No challenge/429 shortcut: this batch only implements ALLOW/OBSERVE/BLOCK.
	r.forward(w, req, s, tr, !bypass && p.EnableResponseDetect, finish, start)
}

func (r *Runtime) detectNormalizedFusion(ctx context.Context, h fusion.HTTPContext, s *Site, p fusion.Policy) fusion.FinalVerdict {
	if s != nil {
		mode := s.Cfg.Mode
		if mode == "" {
			mode = r.Config().Mode
		}
		if mode == config.ModeOff {
			return normalizedBypass(h, "POLICY_SKIP")
		}
	}
	req, err := fusionRequest(h)
	if err != nil {
		return fusion.FinalVerdict{TraceID: h.TraceID, SiteID: h.SiteID, Verdict: fusion.Observe, RiskLevel: fusion.RiskInfo, CapabilityInsufficient: true, Diagnostics: []string{"invalid_http_context"}}
	}
	h.RawPath = req.URL.Path
	if fusionWhitelisted(h, p) {
		return normalizedBypass(h, "IP_WHITELIST")
	}
	req = r.pinRules(req.WithContext(ctx))
	tr := tx.New()
	tr.ID = h.TraceID
	if err = tr.Populate(req, h.SiteID, "", nil, r.normalizedBodyLimit()); err != nil {
		return fusion.FinalVerdict{TraceID: h.TraceID, SiteID: h.SiteID, Verdict: fusion.Observe, RiskLevel: fusion.RiskInfo, CapabilityInsufficient: true, Diagnostics: []string{"invalid_http_context"}}
	}
	// Derive semantic inputs from the same parsed request as gateway rules.
	// Do not trust a caller-supplied decoded-param map to disagree with the wire.
	h.RawPath, h.URI, h.RawBody = tr.Path, tr.RequestURI, append([]byte(nil), tr.Body...)
	h.BodyTruncated = h.BodyTruncated || tr.BodyCut
	h.Headers, h.DecodedParams = map[string]string{}, map[string]string{}
	for key, values := range tr.Header {
		h.Headers[key] = strings.Join(values, ", ")
	}
	for _, arg := range tr.Args.All {
		h.DecodedParams[arg.Name] = arg.Value
	}
	h.UserAgent = tr.Header.Get("User-Agent")
	signals := r.normalizedSignals(req, s, tr, &p)
	return r.fusion.DetectWithPolicy(ctx, h, p, signals)
}

// MatchRulesFusion's historical single-Result API aggregates rule/CMS output.
// It is a diagnostic RPC, not a replacement for the independent module inputs
// passed to the final merger by DetectFusion.
func (r *Runtime) matchNormalizedRules(h fusion.HTTPContext, p fusion.Policy) fusion.Result {
	out := normalizedClean(h.TraceID, fusion.ModuleRuleEngine)
	req, err := fusionRequest(h)
	if err != nil {
		out.Status = fusion.ModuleError
		out.Diagnostics = []string{"invalid_http_context"}
		return out
	}
	tr := tx.New()
	tr.ID = h.TraceID
	if tr.Populate(req, h.SiteID, "", nil, r.normalizedBodyLimit()) != nil {
		out.Status = fusion.ModuleError
		out.Diagnostics = []string{"invalid_http_context"}
		return out
	}
	results := r.normalizedRules(r.pinRules(req), tr, p)
	out.Status = fusion.ModuleSkipped
	for _, v := range results {
		if !p.Enabled(v.Source) {
			continue
		}
		if out.Status == fusion.ModuleSkipped {
			out.Status = v.Status
		}
		if v.Status != fusion.ModuleSuccess {
			out.Status = v.Status
		}
		out.Diagnostics = append(out.Diagnostics, v.Diagnostics...)
		if len(v.Evidences) == 0 {
			continue
		}
		if len(out.Evidences) == 0 {
			out.Confidence = 0
		}
		out.Verdict = fusion.Observe
		out.Score, out.Confidence = max(out.Score, v.Score), max(out.Confidence, v.Confidence)
		out.RiskLevel = max(out.RiskLevel, v.RiskLevel)
		out.CriticalConfirmed = out.CriticalConfirmed || v.CriticalConfirmed
		out.Conflict = out.Conflict || v.Conflict
		out.Evidences = append(out.Evidences, v.Evidences...)
	}
	return out
}

func (r *Runtime) normalizedBodyLimit() int {
	limit := r.Config().Rules.BodyLimit
	if limit <= 0 {
		return config.DefaultBodyLimit
	}
	return limit
}
