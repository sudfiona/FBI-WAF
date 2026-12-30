package fusion

import "fmt"

// Merge fuses one effective result per source. Duplicate detector outputs do
// not multiply a module's weight; the highest confidence is authoritative.
// ALLOW/unspecified results, stale traces and invalid numbers never add score.
func Merge(c HTTPContext, p Policy, results []Result) FinalVerdict {
	if p.DecisionProfile != "" {
		return mergeNormalized(c, p, results)
	}
	f := FinalVerdict{TraceID: c.TraceID, SiteID: c.SiteID, Verdict: Allow, RiskLevel: RiskInfo, BlockReason: "no module hit", Evidences: []Evidence{}}
	if err := p.Validate(); err != nil {
		f.Diagnostics = []string{"invalid_policy: " + err.Error()}
		return f
	}
	if whitelist(c, p) {
		f.BlockReason = "whitelist matched"
		return f
	}
	chosen := map[Source]Result{}
	for _, r := range results {
		hadEvidence := len(r.Evidences) > 0
		validEvidence := make([]Evidence, 0, len(r.Evidences))
		for _, e := range r.Evidences {
			if finite(e.Confidence) && e.Confidence >= 0 && e.Confidence <= 1 {
				validEvidence = append(validEvidence, e)
			}
		}
		r.Evidences = validEvidence
		if hadEvidence && len(r.Evidences) == 0 {
			// An originally non-empty evidence list that was sanitized away is a
			// malformed module response and cannot contribute to policy decisions.
			f.Diagnostics = append(f.Diagnostics, fmt.Sprintf("module_protocol_error: source=%d trace_id=%s invalid_evidence", r.Source, r.TraceID))
			continue
		}
		if !p.Enabled(r.Source) || !confidence(r.Confidence) || r.RiskLevel < RiskInfo || r.RiskLevel > RiskCritical || (r.TraceID != "" && r.TraceID != c.TraceID) || (r.Verdict != Observe && r.Verdict != Block) {
			continue
		}
		if len(r.Evidences) == 0 {
			f.Diagnostics = append(f.Diagnostics, fmt.Sprintf("module_protocol_error: source=%d trace_id=%s verdict=%s missing_evidence", r.Source, r.TraceID, r.Verdict))
			continue
		}
		old, ok := chosen[r.Source]
		if !ok || r.Confidence > old.Confidence || (r.Confidence == old.Confidence && r.RiskLevel > old.RiskLevel) {
			chosen[r.Source] = r
		}
	}
	if len(chosen) == 0 {
		return enforceMode(c, p, f)
	}
	single := false
	onlyLowRules := true
	seen := map[string]bool{}
	// Fixed order makes evidence, scores and decisions reproducible.
	for src := ModuleGateway; src <= ModuleResponseScan; src++ {
		r, ok := chosen[src]
		if !ok {
			continue
		}
		f.Score += p.ModuleWeightMap[src] * r.Confidence
		if r.RiskLevel > f.RiskLevel {
			f.RiskLevel = r.RiskLevel
		}
		if r.RiskLevel >= RiskHigh && r.Confidence >= p.SingleBlockCut {
			single = true
		}
		if src != ModuleRuleEngine || r.Confidence >= p.LowConfidenceCut {
			onlyLowRules = false
		}
		for _, e := range r.Evidences {
			if !finite(e.Confidence) || e.Confidence < 0 || e.Confidence > 1 {
				continue
			}
			e.Source = src // a module cannot impersonate a second evidence source
			key := fmt.Sprintf("%d:%s:%s", src, e.AttackType, e.PayloadSnippet)
			if !seen[key] {
				seen[key] = true
				f.Evidences = append(f.Evidences, cloneEvidence(e))
			}
		}
	}
	switch {
	case single:
		f.Verdict, f.BlockReason = Block, "high confidence single module attack"
	case f.Score >= p.BlockThreshold:
		f.Verdict, f.BlockReason = Block, "composite score exceed block threshold"
	case f.Score >= p.ObserveThreshold:
		f.Verdict, f.BlockReason = Observe, "composite score exceed observe threshold"
	default:
		f.BlockReason = "score below threshold"
	}
	if f.Verdict == Block && !single && p.ObserveLowConfidenceRules && onlyLowRules {
		f.Verdict, f.BlockReason = Observe, "low confidence rules degraded to observe"
		f.Diagnostics = append(f.Diagnostics, "low_conf_downgrade")
	}
	if f.Verdict == Block {
		f.BlockTTLSec = p.AutoBanTTLSec
	}
	return enforceMode(c, p, f)
}

func enforceMode(c HTTPContext, p Policy, f FinalVerdict) FinalVerdict {
	if p.ObserveOnly || c.IsMirrorTraffic {
		if f.Verdict == Block {
			f.Verdict = Observe
			f.BlockReason += " ; observe-only or mirror mode forced"
		}
		f.BlockTTLSec = 0
	}
	return f
}
