package fusion

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
)

func normalizedResult(src Source, score float64) Result {
	v := Observe
	if score == 0 {
		v = Allow
	}
	r := Result{TraceID: "t-1", Source: src, Status: ModuleSuccess, Verdict: v, RiskLevel: RiskMedium, Score: score, Confidence: .8}
	if score > 0 {
		r.Evidences = []Evidence{{AttackType: "sqli", Reason: "detected", Position: "query:q", Confidence: .8}}
	}
	return r
}

func TestNormalizedPolicyBoundaries(t *testing.T) {
	p := PlanPolicy()
	if p.Validate() != nil || !p.ObserveOnly || p.EnableRASP || p.EnableHIPS || p.AdminMaxBanTTLSec != 300 || DefaultPolicy().DecisionProfile != "" {
		t.Fatal(p)
	}
	mutations := []func(*Policy){
		func(p *Policy) { p.DecisionProfile = "future" },
		func(p *Policy) { p.BlockThreshold = .649 }, func(p *Policy) { p.BlockThreshold = .851 },
		func(p *Policy) { p.ObserveThreshold = .299 }, func(p *Policy) { p.ObserveThreshold = .551 },
		func(p *Policy) { p.SingleBlockCut = .879 }, func(p *Policy) { p.SingleBlockCut = .951 },
		func(p *Policy) { p.ModuleWeightMap[ModuleRuleEngine] = .3 }, func(p *Policy) { p.ModuleWeightMap[ModuleRuleEngine] = -.25 },
		func(p *Policy) { p.ModuleWeightMap[ModuleRuleEngine] = math.NaN() },
		func(p *Policy) { p.ModuleWeightMap[ModuleGateway] = .1; p.ModuleWeightMap[ModuleSemanticEngine] -= .1 },
		func(p *Policy) { p.ModuleWeightMap[ModuleRASP] = .1; p.ModuleWeightMap[ModuleSemanticEngine] -= .1 },
		func(p *Policy) {
			p.ModuleWeightMap[ModuleResponseScan] = .1
			p.ModuleWeightMap[ModuleSemanticEngine] -= .1
		},
		func(p *Policy) { p.AutoBanTTLSec = 301 },
	}
	for i, change := range mutations {
		q := PlanPolicy()
		change(&q)
		if q.Validate() == nil {
			t.Fatalf("accepted invalid mutation %d", i)
		}
		f := Merge(testCtx(), q, nil)
		if f.Verdict != Observe || !f.CapabilityInsufficient {
			t.Fatal(f)
		}
	}
	for _, bounds := range [][3]float64{{.65, .30, .88}, {.85, .55, .95}} {
		q := PlanPolicy()
		q.BlockThreshold, q.ObserveThreshold, q.SingleBlockCut = bounds[0], bounds[1], bounds[2]
		if err := q.Validate(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestNormalizedWeightsNoHitAndFloor(t *testing.T) {
	p := PlanPolicy()
	p.ObserveOnly = false
	f := Merge(testCtx(), p, []Result{normalizedResult(ModuleRuleEngine, .8), normalizedResult(ModuleSemanticEngine, 0)})
	if math.Abs(f.Score-(.25*.8/.65)) > 1e-9 || math.Abs(f.ExecutedWeight-.65) > 1e-9 || len(f.ExecutedModules) != 2 || f.CapabilityInsufficient || f.Verdict != Allow {
		t.Fatal(f)
	}
	if math.Abs(f.EffectiveWeights[ModuleRuleEngine]-.25/.65) > 1e-9 || f.ModuleStatuses[ModuleSemanticEngine] != ModuleSuccess {
		t.Fatal(f)
	}
	f = Merge(testCtx(), p, []Result{normalizedResult(ModuleRuleEngine, 0)})
	if f.Verdict != Observe || !f.CapabilityInsufficient || f.ExecutedWeight != .25 {
		t.Fatal(f)
	}
	p.ModuleWeightMap = map[Source]float64{ModuleSemanticEngine: .3, ModuleRuleEngine: .2, ModuleCMSHarden: .3, ModuleBotCC: .2}
	f = Merge(testCtx(), p, []Result{normalizedResult(ModuleSemanticEngine, 0), normalizedResult(ModuleRuleEngine, 0)})
	if f.CapabilityInsufficient || f.Verdict != Allow {
		t.Fatal("exact .5 boundary", f)
	}
}

func TestNormalizedSemanticMissingAndExplicitCritical(t *testing.T) {
	p := PlanPolicy()
	p.ObserveOnly = false
	rows := []Result{normalizedResult(ModuleRuleEngine, 1), normalizedResult(ModuleBotCC, 1), normalizedResult(ModuleCMSHarden, 1)}
	f := Merge(testCtx(), p, rows)
	if f.Verdict != Observe || f.Score >= p.BlockThreshold || f.CapabilityInsufficient {
		t.Fatal(f)
	}
	rows[0].RiskLevel = RiskCritical
	rows[0].Confidence = .95
	f = Merge(testCtx(), p, rows)
	if f.Verdict != Observe {
		t.Fatal("risk/confidence alone bypassed cap", f)
	}
	rows[0].CriticalConfirmed = true
	f = Merge(testCtx(), p, rows)
	if f.Verdict != Block || f.BlockTTLSec != 300 {
		t.Fatal(f)
	}
	rows[0].Confidence = .89
	f = Merge(testCtx(), p, rows)
	if f.Verdict != Observe {
		t.Fatal("aggregate confidence used for override", f)
	}
}

func TestNormalizedMissingInvalidAndAsync(t *testing.T) {
	p := PlanPolicy()
	p.ObserveOnly = false
	for _, status := range []ModuleStatus{"", ModuleTimeout, ModuleUnknown, ModuleSkipped, ModuleError, "invented"} {
		r := normalizedResult(ModuleSemanticEngine, 1)
		r.Status = status
		r.CriticalConfirmed = true
		r.RiskLevel = RiskCritical
		r.Confidence = 1
		f := Merge(testCtx(), p, []Result{r})
		if f.Verdict != Observe || f.ExecutedWeight != 0 || len(f.Evidences) != 0 {
			t.Fatal(status, f)
		}
	}
	for _, alter := range []func(*Result){
		func(r *Result) { r.Score = math.NaN() }, func(r *Result) { r.Score = 1.01 }, func(r *Result) { r.TraceID = "other" },
		func(r *Result) { r.TraceID = "" }, func(r *Result) { r.Evidences = nil }, func(r *Result) { r.Evidences[0].Confidence = math.Inf(1) },
		func(r *Result) { r.Evidences[0].Reason = "" }, func(r *Result) { r.Confidence = 0 },
	} {
		r := normalizedResult(ModuleSemanticEngine, 1)
		alter(&r)
		f := Merge(testCtx(), p, []Result{r})
		if f.Verdict != Observe || f.ExecutedWeight != 0 || f.ModuleStatuses[ModuleSemanticEngine] != ModuleError {
			t.Fatal(f)
		}
	}
	for _, src := range []Source{ModuleRASP, ModuleHIPS, ModuleResponseScan} {
		r := normalizedResult(src, 1)
		r.CriticalConfirmed = true
		r.RiskLevel = RiskCritical
		r.Confidence = 1
		f := Merge(testCtx(), p, []Result{r})
		if f.Verdict != Observe || f.ExecutedWeight != 0 || len(f.Evidences) != 0 {
			t.Fatal(f)
		}
	}
}

func TestNormalizedConflictReviewAndEvidence(t *testing.T) {
	p := PlanPolicy()
	p.ObserveOnly = false
	attack := normalizedResult(ModuleSemanticEngine, 1)
	attack.CriticalConfirmed = true
	attack.RiskLevel = RiskCritical
	attack.Confidence = .95
	benign := normalizedResult(ModuleRuleEngine, 0)
	benign.Evidences = []Evidence{{AttackType: "sqli", Position: "query:q", Reason: "explicit benign grammar", Confidence: .9}}
	base := Merge(testCtx(), p, []Result{attack, normalizedResult(ModuleRuleEngine, 0)})
	f := Merge(testCtx(), p, []Result{attack, benign})
	if base.Verdict != Block || f.Verdict != Observe || !f.ConflictPendingReview || len(f.Evidences) != 2 || f.Confidence >= base.Confidence || f.BlockTTLSec != 0 {
		t.Fatal(f)
	}
	benign.Evidences[0].Position = "body:other"
	f = Merge(testCtx(), p, []Result{attack, benign})
	if f.ConflictPendingReview || f.Verdict != Block {
		t.Fatal("unrelated evidence conflict", f)
	}
	attack.Conflict = true
	f = Merge(testCtx(), p, []Result{attack})
	if f.Verdict != Observe || !f.ConflictPendingReview {
		t.Fatal(f)
	}
}

func TestNormalizedDuplicatesObservationAndClone(t *testing.T) {
	p := PlanPolicy()
	p.ObserveOnly = false
	r := normalizedResult(ModuleSemanticEngine, 1)
	r.CriticalConfirmed = true
	r.RiskLevel = RiskCritical
	r.Confidence = .95
	f := Merge(testCtx(), p, []Result{r, r})
	if f.ExecutedWeight != .4 || len(f.ExecutedModules) != 1 || len(f.Evidences) != 1 || f.Verdict != Block {
		t.Fatal(f)
	}
	clone := cloneFinal(f)
	clone.EffectiveWeights[ModuleSemanticEngine] = 99
	clone.ModuleStatuses[ModuleSemanticEngine] = ModuleError
	clone.ExecutedModules[0] = ModuleRASP
	if f.EffectiveWeights[ModuleSemanticEngine] != 1 || f.ModuleStatuses[ModuleSemanticEngine] != ModuleSuccess || f.ExecutedModules[0] != ModuleSemanticEngine {
		t.Fatal("shallow clone")
	}
	p.ObserveOnly = true
	f = Merge(testCtx(), p, []Result{r})
	if f.Verdict != Observe || f.BlockTTLSec != 0 {
		t.Fatal(f)
	}
	p.ObserveOnly = false
	c := testCtx()
	c.IsMirrorTraffic = true
	f = Merge(c, p, []Result{r})
	if f.Verdict != Observe || f.BlockTTLSec != 0 {
		t.Fatal(f)
	}
	r.Status = ModuleTimeout
	f = Merge(testCtx(), p, []Result{normalizedResult(ModuleSemanticEngine, 0), r})
	if f.ExecutedWeight != 0 || f.ModuleStatuses[ModuleSemanticEngine] != ModuleUnknown {
		t.Fatal(f)
	}
}

func TestNormalizedCompositeBlock(t *testing.T) {
	p := PlanPolicy()
	p.ObserveOnly = false
	f := Merge(testCtx(), p, []Result{normalizedResult(ModuleSemanticEngine, .8), normalizedResult(ModuleRuleEngine, .8)})
	if f.Verdict != Block || math.Abs(f.Score-.8) > 1e-9 {
		t.Fatal(f)
	}
}

func TestNormalizedEvidenceDeterminismAndModuleOutputCopy(t *testing.T) {
	p := PlanPolicy()
	p.ObserveOnly = false
	a := normalizedResult(ModuleRuleEngine, .8)
	b := normalizedResult(ModuleSemanticEngine, .8)
	a.Evidences[0].Source = ModuleHIPS
	a.Evidences[0].Extra = map[string]string{"origin": "original"}
	x := Merge(testCtx(), p, []Result{a, b})
	y := Merge(testCtx(), p, []Result{b, a})
	xj, _ := json.Marshal(x)
	yj, _ := json.Marshal(y)
	if string(xj) != string(yj) {
		t.Fatalf("nondeterministic: %s vs %s", xj, yj)
	}
	if len(x.ModuleOutputs) != 2 {
		t.Fatal(x)
	}
	a.Evidences[0].Extra["origin"] = "changed"
	for _, o := range x.ModuleOutputs {
		for _, e := range o.Evidences {
			if e.Source != o.Source {
				t.Fatal("forged evidence source retained", o)
			}
		}
		if o.Source == ModuleRuleEngine && o.Evidences[0].Extra["origin"] != "original" {
			t.Fatal("module evidence was aliased")
		}
	}
	copy := cloneFinal(x)
	copy.ModuleOutputs[0].Evidences[0].Reason = "modified"
	if x.ModuleOutputs[0].Evidences[0].Reason == "modified" {
		t.Fatal("clone module output aliased")
	}
	rows := []Result{normalizedResult(ModuleRuleEngine, 1), normalizedResult(ModuleBotCC, 1), normalizedResult(ModuleCMSHarden, 1)}
	f := Merge(testCtx(), p, rows)
	if f.RawScore != 1 || f.Score >= p.BlockThreshold {
		t.Fatal(f)
	}
}

func TestNormalizedRuleFailureCannotAppearNormal(t *testing.T) {
	p := PlanPolicy()
	p.ObserveOnly = false
	for _, status := range []ModuleStatus{ModuleError, ModuleTimeout, ModuleUnknown} {
		r := Result{Source: ModuleRuleEngine, TraceID: testCtx().TraceID, Status: status}
		rows := []Result{r, normalizedResult(ModuleSemanticEngine, 0), normalizedResult(ModuleBotCC, 0)}
		f := Merge(testCtx(), p, rows)
		if f.CapabilityInsufficient || f.Verdict != Observe {
			t.Fatal(f)
		}
		rows[1] = normalizedResult(ModuleSemanticEngine, 1)
		rows[1].CriticalConfirmed = true
		rows[1].RiskLevel = RiskCritical
		rows[1].Confidence = .95
		f = Merge(testCtx(), p, rows)
		if f.Verdict != Block {
			t.Fatal("independent critical was overwritten", f)
		}
	}
}

func TestNormalizedDiagnosticsBoundedPreservedAndUnscored(t *testing.T) {
	p := PlanPolicy()
	p.ObserveOnly = false
	rule := Result{TraceID: "t-1", Source: ModuleRuleEngine, Status: ModuleError, Diagnostics: []string{"rule_engine_error: panic\n", "same", "same"}}
	sem := normalizedResult(ModuleSemanticEngine, 0)
	sem.Diagnostics = []string{"semantic_model_timeout", strings.Repeat("x", 300) + "\n", "safe\r\n\t", "same", "d4", "d5", "d6", "d7", "must_not_appear"}
	f := Merge(testCtx(), p, []Result{rule, sem})
	if f.Score != 0 || f.ExecutedWeight != .4 || f.Verdict != Observe {
		t.Fatal(f)
	}
	joined := strings.Join(f.Diagnostics, ";")
	if !strings.Contains(joined, "rule_engine_error: panic ") || !strings.Contains(joined, "semantic_model_timeout") || strings.Contains(joined, "must_not_appear") {
		t.Fatal(f.Diagnostics)
	}
	seen := map[string]bool{}
	for _, d := range f.Diagnostics {
		if len(d) > 256 || strings.ContainsAny(d, "\r\n\t") || seen[d] {
			t.Fatal(d)
		}
		seen[d] = true
	}
	for _, o := range f.ModuleOutputs {
		for _, d := range o.Diagnostics {
			if len(d) > 256 || strings.ContainsAny(d, "\r\n\t") {
				t.Fatal(o)
			}
		}
	}
}

func TestNormalizedGatewayNotWeightedExecutionModule(t *testing.T) {
	p := PlanPolicy()
	p.ObserveOnly = false
	r := normalizedResult(ModuleGateway, 1)
	r.Confidence = 1
	r.CriticalConfirmed = true
	r.RiskLevel = RiskCritical
	f := Merge(testCtx(), p, []Result{r})
	if f.Verdict != Block || f.ModuleStatuses[ModuleGateway] != ModuleSuccess || len(f.ModuleOutputs) != 1 || len(f.ExecutedModules) != 0 || len(f.EffectiveWeights) != 0 || f.ExecutedWeight != 0 {
		t.Fatal(f)
	}
}
