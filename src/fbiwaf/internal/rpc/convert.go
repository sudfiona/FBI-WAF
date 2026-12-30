package rpc

import (
	"encoding/hex"
	"fbiwaf/internal/fusion"
	wafpb "fbiwaf/internal/pb"
	"sort"
	"strings"
	"unicode/utf8"
)

// PolicySchemaVersion identifies support for normalized-v1 policy/result fields.
const PolicySchemaVersion uint32 = 1

func fromPolicy(p *wafpb.SitePolicySnapshot) fusion.Policy {
	out := fusion.DefaultPolicy()
	if p == nil {
		return out
	}
	out.DecisionProfile = p.DecisionProfile
	out.AdminMaxBanTTLSec = p.AdminMaxBanTtlSec
	out.EnableSemantic = p.EnableSemantic
	out.EnableRuleEngine = p.EnableRuleEngine
	out.EnableCMSHarden = p.EnableCmsHarden
	out.EnableBotCC = p.EnableBotCc
	out.EnableResponseDetect = p.EnableResponseDetect
	out.EnableRASP = p.EnableRasp
	out.EnableHIPS = p.EnableHips
	out.SemanticMode = p.SemanticMode
	out.GlobalWhitelistIP = append([]string(nil), p.GlobalWhitelistIp...)
	out.SiteWhitelistPath = append([]string(nil), p.SiteWhitelistPath...)
	out.BlockThreshold = p.BlockThreshold
	out.ObserveThreshold = p.ObserveThreshold
	out.SingleBlockCut = p.SingleBlockCut
	out.AutoBanTTLSec = p.AutoBanTtlSec
	out.ObserveOnly = p.ObserveOnly
	out.ObserveLowConfidenceRules = p.ObserveLowConfidenceRules
	out.LowConfidenceCut = p.LowConfidenceCut
	out.ModuleWeightMap = make(map[fusion.Source]float64, len(p.ModuleWeightMap))
	for k, v := range p.ModuleWeightMap {
		out.ModuleWeightMap[fusion.Source(k)] = v
	}
	out.Version = p.Version
	for _, entry := range p.ParameterWhitelist {
		out.ParameterWhitelist = append(out.ParameterWhitelist, fusion.ParameterWhitelistEntry{Path: entry.GetPath(), Method: entry.GetMethod(), Parameters: copyParameters(entry.GetParameters())})
	}
	return out
}

func toPolicy(p fusion.Policy, siteID, version string) *wafpb.SitePolicySnapshot {
	out := &wafpb.SitePolicySnapshot{
		DecisionProfile: p.DecisionProfile, AdminMaxBanTtlSec: p.AdminMaxBanTTLSec, SchemaVersion: PolicySchemaVersion,
		EnableSemantic: p.EnableSemantic, EnableRuleEngine: p.EnableRuleEngine, EnableCmsHarden: p.EnableCMSHarden,
		EnableBotCc: p.EnableBotCC, EnableResponseDetect: p.EnableResponseDetect, EnableRasp: p.EnableRASP, EnableHips: p.EnableHIPS,
		SemanticMode: p.SemanticMode, GlobalWhitelistIp: append([]string(nil), p.GlobalWhitelistIP...), SiteWhitelistPath: append([]string(nil), p.SiteWhitelistPath...),
		BlockThreshold: p.BlockThreshold, ObserveThreshold: p.ObserveThreshold, SingleBlockCut: p.SingleBlockCut, AutoBanTtlSec: p.AutoBanTTLSec,
		ObserveOnly: p.ObserveOnly, ObserveLowConfidenceRules: p.ObserveLowConfidenceRules, LowConfidenceCut: p.LowConfidenceCut, Version: version,
		ModuleWeightMap: make(map[int32]float64, len(p.ModuleWeightMap)),
		SiteId:          siteID,
	}
	for k, v := range p.ModuleWeightMap {
		out.ModuleWeightMap[int32(k)] = v
	}
	for _, entry := range p.ParameterWhitelist {
		out.ParameterWhitelist = append(out.ParameterWhitelist, &wafpb.ParameterWhitelistEntry{Path: entry.Path, Method: entry.Method, Parameters: copyParameters(entry.Parameters)})
	}
	return out
}

func copyParameters(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func fromHTTP(p *wafpb.HTTPContext) fusion.HTTPContext {
	out := fusion.HTTPContext{TraceID: p.TraceId, SiteID: p.SiteId, ClientIP: p.ClientIp, ClientPort: p.ClientPort, Method: p.Method, URI: p.Uri, RawPath: p.RawPath, Headers: p.Headers, RawBody: p.RawBody, DecodedParams: p.DecodedParams, Cookies: p.Cookies, IsMirrorTraffic: p.IsMirrorTraffic, IsHTTPS: p.IsHttps, UserAgent: p.UserAgent}
	out.BodyTruncated = p.BodyTruncated
	if p.Session != nil {
		out.Session = fusion.SessionContext{SessionID: p.Session.SessionId, Fingerprint: p.Session.Fingerprint, RequestCountWindow: p.Session.RequestCountWindow, LastSeenTS: p.Session.LastSeenTs, KnownGoodBot: p.Session.KnownGoodBot}
	}
	return out
}

func toEvidence(e fusion.Evidence) *wafpb.Evidence {
	return &wafpb.Evidence{Source: wafpb.ModuleSource(e.Source), Position: wireText(e.Position), AttackType: wireText(e.AttackType), Confidence: e.Confidence, PayloadSnippet: wireText(e.PayloadSnippet), Reason: wireText(e.Reason), Extra: wireEvidenceExtra(e.Extra)}
}

// Detection retains arbitrary bytes. Only protobuf diagnostic strings require UTF-8.
func wireText(value string) string { return strings.ToValidUTF8(value, "\ufffd") }

func wireEvidenceExtra(in map[string]string) map[string]string {
	if in == nil {
		return nil
	}
	out := make(map[string]string, len(in))
	var invalid []string
	for key, value := range in {
		if utf8.ValidString(key) {
			out[key] = wireText(value)
		} else {
			invalid = append(invalid, key)
		}
	}
	// Valid keys keep their identity. Encode invalid keys without discarding entries
	// when their display replacement or encoded spelling collides with a valid key.
	sort.Strings(invalid)
	for _, original := range invalid {
		key := "invalid-utf8:" + hex.EncodeToString([]byte(original))
		for {
			if _, exists := out[key]; !exists {
				break
			}
			key += "#"
		}
		out[key] = wireText(in[original])
	}
	return out
}

func toFinal(f fusion.FinalVerdict) *wafpb.FinalVerdict {
	out := &wafpb.FinalVerdict{TraceId: wireText(f.TraceID), SiteId: wireText(f.SiteID), Verdict: wafpb.Verdict(f.Verdict), RiskLevel: wafpb.RiskLevel(f.RiskLevel), BlockReason: wireText(f.BlockReason), BlockTtlSec: f.BlockTTLSec, Score: f.Score}
	out.RawScore, out.ExecutedWeight, out.Confidence = f.RawScore, f.ExecutedWeight, f.Confidence
	out.CapabilityInsufficient, out.ConflictPendingReview = f.CapabilityInsufficient, f.ConflictPendingReview
	for _, r := range f.ModuleOutputs {
		out.ModuleOutputs = append(out.ModuleOutputs, toModuleResult(r))
	}
	for _, src := range f.ExecutedModules {
		out.ExecutedModules = append(out.ExecutedModules, wafpb.ModuleSource(src))
	}
	if f.EffectiveWeights != nil {
		out.EffectiveWeights = make(map[int32]float64, len(f.EffectiveWeights))
		for src, weight := range f.EffectiveWeights {
			out.EffectiveWeights[int32(src)] = weight
		}
	}
	if f.ModuleStatuses != nil {
		out.ModuleStatuses = make(map[int32]string, len(f.ModuleStatuses))
		for src, status := range f.ModuleStatuses {
			out.ModuleStatuses[int32(src)] = wireText(string(status))
		}
	}
	if f.Diagnostics != nil {
		out.Diagnostics = make([]string, len(f.Diagnostics))
		for i, diagnostic := range f.Diagnostics {
			out.Diagnostics[i] = wireText(diagnostic)
		}
	}
	for _, e := range f.Evidences {
		out.Evidences = append(out.Evidences, toEvidence(e))
	}
	return out
}

func toModuleResult(r fusion.Result) *wafpb.ModuleDetectResult {
	out := toResult(r.TraceID, r.Source, r.Verdict, r.RiskLevel, r.Confidence, r.Evidences)
	out.Status, out.Score = wireText(string(r.Status)), r.Score
	out.CriticalConfirmed, out.Conflict = r.CriticalConfirmed, r.Conflict
	for _, diagnostic := range r.Diagnostics {
		out.Diagnostics = append(out.Diagnostics, wireText(diagnostic))
	}
	return out
}
func toResult(trace string, source fusion.Source, verdict fusion.Verdict, risk fusion.RiskLevel, confidence float64, evidences []fusion.Evidence) *wafpb.ModuleDetectResult {
	out := &wafpb.ModuleDetectResult{TraceId: wireText(trace), Source: wafpb.ModuleSource(source), Verdict: wafpb.Verdict(verdict), RiskLevel: wafpb.RiskLevel(risk), Confidence: confidence}
	for _, e := range evidences {
		out.Evidences = append(out.Evidences, toEvidence(e))
	}
	return out
}
