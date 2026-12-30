package fusion

import (
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"
	"unicode/utf8"
)

const DecisionProfileNormalizedV1 = "normalized-v1"

// ModuleStatus describes execution, not a threat verdict. Empty is UNKNOWN,
// never a successful no-hit. Only SUCCESS contributes effective weight.
type ModuleStatus string

const (
	ModuleSuccess ModuleStatus = "SUCCESS"
	ModuleTimeout ModuleStatus = "TIMEOUT"
	ModuleUnknown ModuleStatus = "UNKNOWN"
	ModuleSkipped ModuleStatus = "SKIPPED"
	ModuleError   ModuleStatus = "ERROR"
)

// PlanPolicy opts into the documented scoring contract conservatively.
// DefaultPolicy remains the compatibility profile for existing deployments.
func PlanPolicy() Policy {
	p := DefaultPolicy()
	p.DecisionProfile = DecisionProfileNormalizedV1
	p.AdminMaxBanTTLSec = 300
	p.ObserveOnly = true
	p.EnableRASP, p.EnableHIPS = false, false
	return p
}

func weightedSource(s Source) bool {
	return s == ModuleRuleEngine || s == ModuleSemanticEngine || s == ModuleCMSHarden || s == ModuleBotCC
}

func validateNormalizedPolicy(p Policy) error {
	if !finite(p.BlockThreshold) || p.BlockThreshold < .65 || p.BlockThreshold > .85 {
		return fmt.Errorf("block_threshold must be in [0.65,0.85]")
	}
	if !finite(p.ObserveThreshold) || p.ObserveThreshold < .30 || p.ObserveThreshold > .55 {
		return fmt.Errorf("observe_threshold must be in [0.30,0.55]")
	}
	if !finite(p.SingleBlockCut) || p.SingleBlockCut < .88 || p.SingleBlockCut > .95 {
		return fmt.Errorf("single_block_cut must be in [0.88,0.95]")
	}
	if p.AdminMaxBanTTLSec < 0 || p.AdminMaxBanTTLSec > 86400 || p.AutoBanTTLSec < 0 || p.AutoBanTTLSec > p.AdminMaxBanTTLSec {
		return fmt.Errorf("auto_ban_ttl_sec exceeds administrator maximum")
	}
	sum := 0.0
	for src, w := range p.ModuleWeightMap {
		if !finite(w) || w < 0 || w > 1 || (!weightedSource(src) && w != 0) {
			return fmt.Errorf("invalid normalized module weight for %d", src)
		}
		sum += w
	}
	if math.Abs(sum-1) > 1e-9 {
		return fmt.Errorf("normalized module weights must sum to 1")
	}
	return nil
}

func normalizedStatus(s ModuleStatus) ModuleStatus {
	switch s {
	case ModuleSuccess, ModuleTimeout, ModuleSkipped, ModuleError:
		return s
	default:
		return ModuleUnknown
	}
}

func validNormalizedResult(c HTTPContext, r Result) bool {
	if r.TraceID != c.TraceID || !finite(r.Score) || r.Score < 0 || r.Score > 1 || !finite(r.Confidence) || r.Confidence < 0 || r.Confidence > 1 {
		return false
	}
	if r.Verdict != Allow && r.Verdict != Observe && r.Verdict != Block {
		return false
	}
	if r.RiskLevel < RiskInfo || r.RiskLevel > RiskCritical {
		return false
	}
	if r.Verdict == Allow && (r.Score != 0 || r.CriticalConfirmed) {
		return false
	}
	if r.Verdict != Allow && (len(r.Evidences) == 0 || r.Confidence == 0) {
		return false
	}
	for _, e := range r.Evidences {
		if !finite(e.Confidence) || e.Confidence < 0 || e.Confidence > 1 || e.AttackType == "" || e.Reason == "" {
			return false
		}
	}
	return true
}

// mergeNormalized retains execution and evidence separately: a no-hit is a
// successful zero score, while timeout/skip/error are explicit missing capacity.
func mergeNormalized(c HTTPContext, p Policy, results []Result) FinalVerdict {
	f := FinalVerdict{TraceID: c.TraceID, SiteID: c.SiteID, Verdict: Observe, RiskLevel: RiskInfo,
		BlockReason: "detection capability insufficient", Evidences: []Evidence{},
		ExecutedModules: []Source{}, EffectiveWeights: map[Source]float64{}, ModuleStatuses: map[Source]ModuleStatus{}}
	if err := p.Validate(); err != nil {
		f.CapabilityInsufficient = true
		f.Diagnostics = []string{"invalid_policy: " + err.Error(), "detection_capability_insufficient"}
		return enforceMode(c, p, f)
	}
	for src := ModuleGateway; src <= ModuleBotCC; src++ {
		f.ModuleStatuses[src] = ModuleUnknown
		if !p.Enabled(src) {
			f.ModuleStatuses[src] = ModuleSkipped
		}
	}
	if whitelist(c, p) {
		f.Verdict, f.BlockReason = Allow, "whitelist matched"
		return enforceMode(c, p, f)
	}
	chosen := map[Source]Result{}
	failed := map[Source]bool{}
	reported := map[Source]bool{}
	// Claim polarity is keyed by attack type AND position; unrelated benign
	// modules are not contradictory merely because another detector found a hit.
	claims := map[string]int{}
	seenEvidence := map[string]bool{}
	for _, r := range results {
		src := r.Source
		if src < ModuleGateway || src > ModuleBotCC || !p.Enabled(src) {
			continue
		}
		r.Diagnostics = normalizedDiagnostics(r.Diagnostics)
		f.Diagnostics = append(f.Diagnostics, r.Diagnostics...)
		status := normalizedStatus(r.Status)
		if status == ModuleSuccess && !validNormalizedResult(c, r) {
			status = ModuleError
			f.Diagnostics = append(f.Diagnostics, fmt.Sprintf("module_protocol_error: source=%d invalid normalized result", src))
		}
		if status != ModuleSuccess {
			if _, ok := chosen[src]; !ok {
				if !reported[src] || statusPriority(status) > statusPriority(f.ModuleStatuses[src]) {
					f.ModuleStatuses[src] = status
				}
			}
			reported[src] = true
			failed[src] = true
			continue
		}
		f.ModuleStatuses[src] = ModuleSuccess
		r = cloneResult(r)
		for i := range r.Evidences {
			r.Evidences[i].Source = src
		}
		f.ModuleOutputs = append(f.ModuleOutputs, cloneResult(r))
		if r.Conflict {
			f.ConflictPendingReview = true
		}
		polarity := 1
		if r.Verdict == Allow {
			polarity = 2
		}
		for _, e := range r.Evidences {
			e.Source = src
			if e.Position != "" {
				key := e.AttackType + "\x00" + e.Position
				claims[key] |= polarity
				if claims[key] == 3 {
					f.ConflictPendingReview = true
				}
			}
			encoded, _ := json.Marshal(e)
			key := string(encoded)
			if !seenEvidence[key] {
				f.Evidences = append(f.Evidences, cloneEvidence(e))
				seenEvidence[key] = true
			}
		}
		old, ok := chosen[src]
		if ok && (old.Verdict != r.Verdict || old.RiskLevel != r.RiskLevel || old.CriticalConfirmed != r.CriticalConfirmed) {
			f.ConflictPendingReview = true
		}
		if !ok || normalizedResultLess(old, r) {
			chosen[src] = r
		}
	}
	single := false
	for src := ModuleGateway; src <= ModuleBotCC; src++ {
		r, ok := chosen[src]
		if !ok {
			continue
		}
		if failed[src] {
			// Contradictory duplicate transport/execution reports must not make an
			// unavailable detector appear healthy. Retain evidence, but remove capacity.
			f.ModuleStatuses[src] = ModuleUnknown
			f.Diagnostics = append(f.Diagnostics, fmt.Sprintf("module_execution_conflict: source=%d", src))
			continue
		}
		if weightedSource(src) {
			f.ExecutedModules = append(f.ExecutedModules, src)
		}
		w := p.ModuleWeightMap[src]
		f.ExecutedWeight += w
		f.Score += w * r.Score
		f.Confidence += w * r.Confidence
		if r.RiskLevel > f.RiskLevel {
			f.RiskLevel = r.RiskLevel
		}
		if r.CriticalConfirmed && r.RiskLevel >= RiskHigh && r.Confidence >= p.SingleBlockCut {
			single = true
		}
	}
	if f.ExecutedWeight > 0 {
		f.Score /= f.ExecutedWeight
		f.Confidence /= f.ExecutedWeight
		for _, src := range f.ExecutedModules {
			f.EffectiveWeights[src] = p.ModuleWeightMap[src] / f.ExecutedWeight
		}
	}
	f.RawScore = f.Score
	f.CapabilityInsufficient = f.ExecutedWeight < .5
	if f.CapabilityInsufficient {
		f.Diagnostics = append(f.Diagnostics, "detection_capability_insufficient")
	}
	if f.ModuleStatuses[ModuleSemanticEngine] != ModuleSuccess && !single && f.Score >= p.BlockThreshold {
		f.Score = math.Nextafter(p.BlockThreshold, 0)
		f.Diagnostics = append(f.Diagnostics, "semantic_missing_score_capped")
	}
	switch {
	case single:
		f.Verdict, f.BlockReason = Block, "high confidence single module attack"
	case f.Score >= p.BlockThreshold:
		f.Verdict, f.BlockReason = Block, "composite score exceed block threshold"
	case f.Score >= p.ObserveThreshold:
		f.Verdict, f.BlockReason = Observe, "composite score exceed observe threshold"
	case f.CapabilityInsufficient:
		f.Verdict, f.BlockReason = Observe, "detection capability insufficient"
	default:
		f.Verdict, f.BlockReason = Allow, "score below threshold"
	}
	if p.EnableRuleEngine && f.ModuleStatuses[ModuleRuleEngine] != ModuleSuccess && f.ModuleStatuses[ModuleRuleEngine] != ModuleSkipped {
		f.Diagnostics = append(f.Diagnostics, "rule_engine_unavailable")
		if f.Verdict == Allow {
			f.Verdict, f.BlockReason = Observe, "rule engine unavailable"
		}
	}
	if f.ConflictPendingReview {
		f.Verdict, f.BlockReason = Observe, "conflicting evidence pending asynchronous review"
		f.Confidence *= .5
		f.Diagnostics = append(f.Diagnostics, "CONFLICT_PENDING_REVIEW")
	}
	if f.Verdict == Block {
		f.BlockTTLSec = p.AutoBanTTLSec
	}
	// Scheduler completion order is nondeterministic; audit ordering is not.
	sort.Slice(f.Evidences, func(i, j int) bool {
		a, _ := json.Marshal(f.Evidences[i])
		b, _ := json.Marshal(f.Evidences[j])
		return string(a) < string(b)
	})
	sort.Slice(f.ModuleOutputs, func(i, j int) bool {
		a, _ := json.Marshal(f.ModuleOutputs[i])
		b, _ := json.Marshal(f.ModuleOutputs[j])
		return string(a) < string(b)
	})
	sort.Strings(f.Diagnostics)
	unique := f.Diagnostics[:0]
	for _, d := range f.Diagnostics {
		if len(unique) == 0 || unique[len(unique)-1] != d {
			unique = append(unique, d)
		}
	}
	f.Diagnostics = unique
	return enforceMode(c, p, f)
}

// Module diagnostics are untrusted display data, never scoring inputs.
func normalizedDiagnostics(in []string) []string {
	out := make([]string, 0, min(len(in), 8))
	for i, d := range in {
		if i >= 8 {
			break
		}
		if len(d) > 256 {
			d = d[:256]
		}
		for len(d) > 0 && !utf8.ValidString(d) {
			d = d[:len(d)-1]
		}
		d = strings.Map(func(r rune) rune {
			if r < 32 || r == 127 {
				return ' '
			}
			return r
		}, d)
		if d != "" {
			out = append(out, d)
		}
	}
	return out
}

func statusPriority(s ModuleStatus) int {
	switch s {
	case ModuleError:
		return 4
	case ModuleTimeout:
		return 3
	case ModuleUnknown:
		return 2
	case ModuleSkipped:
		return 1
	}
	return 0
}

func normalizedResultLess(a, b Result) bool {
	if a.Score != b.Score {
		return a.Score < b.Score
	}
	if a.Confidence != b.Confidence {
		return a.Confidence < b.Confidence
	}
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) < string(y)
}
