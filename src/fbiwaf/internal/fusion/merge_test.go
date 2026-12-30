package fusion

import (
	"context"
	"math"
	"testing"
	"time"
)

func testPolicy() Policy { return DefaultPolicy() }
func testCtx() HTTPContext {
	return HTTPContext{TraceID: "t-1", SiteID: "s-1", ClientIP: "192.0.2.1", Method: "GET", URI: "/x"}
}
func result(src Source, conf float64, risk RiskLevel) Result {
	return Result{TraceID: "t-1", Source: src, Verdict: Block, RiskLevel: risk, Confidence: conf, Evidences: []Evidence{{AttackType: "sqli", Confidence: conf, PayloadSnippet: "select"}}}
}

func TestT01WhitelistAndT12Disabled(t *testing.T) {
	p := testPolicy()
	p.GlobalWhitelistIP = []string{"192.0.2.0/24"}
	f := Merge(testCtx(), p, []Result{result(ModuleSemanticEngine, 1, RiskCritical)})
	if f.Verdict != Allow || f.BlockTTLSec != 0 || len(f.Evidences) != 0 {
		t.Fatalf("whitelist: %+v", f)
	}
	p.GlobalWhitelistIP = nil
	p.EnableSemantic = false
	f = Merge(testCtx(), p, []Result{result(ModuleSemanticEngine, 1, RiskCritical)})
	if f.Verdict != Allow {
		t.Fatalf("disabled module included: %+v", f)
	}
}
func TestT02EmergencyBlacklistAndObserveNeverBlocks(t *testing.T) {
	c := NewCenter(Options{})
	defer c.Close()
	p := testPolicy()
	if err := c.SetPolicy("s-1", p); err != nil {
		t.Fatal(err)
	}
	if err := c.AddManualBan("s-1", "192.0.2.1", 0, "manual"); err != nil {
		t.Fatal(err)
	}
	f := c.Detect(context.Background(), testCtx(), nil)
	if f.Verdict != Block {
		t.Fatalf("blacklist: %+v", f)
	}
	p.ObserveOnly = true
	f = c.DetectWithPolicy(context.Background(), testCtx(), p, nil)
	if f.Verdict == Block || f.BlockTTLSec != 0 {
		t.Fatalf("observe mode blacklist early return: %+v", f)
	}
}
func TestT03SingleHighConfidenceIsCritical(t *testing.T) {
	f := Merge(testCtx(), testPolicy(), []Result{result(ModuleSemanticEngine, .92, RiskHigh)})
	if f.Verdict != Block || f.RiskLevel != RiskHigh || f.BlockReason != "high confidence single module attack" {
		t.Fatalf("single high: %+v", f)
	}
}
func TestT04ExplicitThresholdClarifiesWeightConflict(t *testing.T) {
	p := testPolicy()
	f := Merge(testCtx(), p, []Result{result(ModuleRuleEngine, .8, RiskMedium)})
	if math.Abs(f.Score-.20) > 1e-9 || f.Verdict != Allow {
		t.Fatalf("canonical T04 arithmetic conflict: %+v", f)
	}
}
func TestT05CompositeObserveAndT16Bot(t *testing.T) {
	p := testPolicy()
	p.ObserveThreshold = .30
	f := Merge(testCtx(), p, []Result{result(ModuleRuleEngine, .8, RiskLow), result(ModuleBotCC, .8, RiskMedium)})
	if f.Verdict != Observe || f.Score < p.ObserveThreshold || f.Score >= p.BlockThreshold {
		t.Fatalf("T05/T16: %+v", f)
	}
}
func TestT06NoHitsAndT19ZeroConfidence(t *testing.T) {
	f := Merge(testCtx(), testPolicy(), []Result{result(ModuleRuleEngine, 0, RiskCritical)})
	if f.Verdict != Allow || f.Score != 0 {
		t.Fatalf("zero confidence included: %+v", f)
	}
}

func TestProtocolErrorResultWithoutEvidenceIsIgnored(t *testing.T) {
	r := result(ModuleSemanticEngine, .99, RiskCritical)
	r.Evidences = nil
	f := Merge(testCtx(), testPolicy(), []Result{r})
	if f.Verdict != Allow || f.Score != 0 || len(f.Evidences) != 0 || !containsPrefix(f.Diagnostics, "module_protocol_error:") {
		t.Fatalf("protocol-invalid result affected verdict: %+v", f)
	}
}
func TestT07AndT10T20ObservationOverrides(t *testing.T) {
	p := testPolicy()
	for _, c := range []HTTPContext{testCtx(), func() HTTPContext { x := testCtx(); x.IsMirrorTraffic = true; return x }()} {
		p.ObserveOnly = !c.IsMirrorTraffic
		f := Merge(c, p, []Result{result(ModuleSemanticEngine, .99, RiskCritical)})
		if f.Verdict != Observe || f.BlockTTLSec != 0 {
			t.Fatalf("observe path: %+v", f)
		}
	}
}
func TestTInvalidNumbersAndPolicyFailOpen(t *testing.T) {
	p := testPolicy()
	for _, v := range []float64{math.NaN(), math.Inf(1), -1, 1.01} {
		f := Merge(testCtx(), p, []Result{result(ModuleRuleEngine, v, RiskCritical)})
		if f.Verdict != Allow || f.Score != 0 {
			t.Fatalf("invalid confidence %v: %+v", v, f)
		}
	}
	p.BlockThreshold = math.NaN()
	f := Merge(testCtx(), p, []Result{result(ModuleSemanticEngine, 1, RiskCritical)})
	if f.Verdict == Block || len(f.Diagnostics) == 0 {
		t.Fatalf("invalid policy affected decision: %+v", f)
	}
}
func TestInvalidEvidenceCannotBlockOrScore(t *testing.T) {
	p := testPolicy()
	r := result(ModuleSemanticEngine, .99, RiskCritical)
	r.Evidences[0].Confidence = math.NaN()
	f := Merge(testCtx(), p, []Result{r})
	if f.Verdict != Allow || f.Score != 0 || len(f.Evidences) != 0 {
		t.Fatalf("invalid evidence affected verdict: %+v", f)
	}
}

func TestEvidenceDedupAndOneSourceCannotMultiplyWeight(t *testing.T) {
	p := testPolicy()
	a := result(ModuleRuleEngine, .4, RiskMedium)
	b := result(ModuleRuleEngine, .8, RiskMedium)
	f := Merge(testCtx(), p, []Result{a, b})
	if f.Score != .2 || len(f.Evidences) != 1 {
		t.Fatalf("duplicate source/evidence: %+v", f)
	}
}
func TestT08TimeoutPanicAndCircuitBreaker(t *testing.T) {
	c := NewCenter(Options{})
	defer c.Close()
	p := testPolicy()
	p.ObserveThreshold = .2
	_ = c.Register(ModuleSemanticEngine, func(ctx context.Context, _ HTTPContext) (Result, error) { <-ctx.Done(); return Result{}, ctx.Err() }, ModuleOptions{Timeout: 2 * time.Millisecond, FailureThreshold: 1})
	_ = c.Register(ModuleRuleEngine, func(context.Context, HTTPContext) (Result, error) { panic("broken") }, ModuleOptions{FailureThreshold: 1})
	f := c.DetectWithPolicy(context.Background(), testCtx(), p, nil)
	if f.Verdict != Allow || !contains(f.Diagnostics, "semantic_timeout") || !contains(f.Diagnostics, "rule_engine_error") {
		t.Fatalf("scheduler degrade: %+v", f)
	}
	f = c.DetectWithPolicy(context.Background(), testCtx(), p, nil)
	if !containsPrefix(f.Diagnostics, "module_2_circuit_open") {
		t.Fatalf("circuit did not open: %+v", f)
	}
}

func contains(a []string, s string) bool {
	for _, v := range a {
		if v == s {
			return true
		}
	}
	return false
}
func containsPrefix(a []string, s string) bool {
	for _, v := range a {
		if len(v) >= len(s) && v[:len(s)] == s {
			return true
		}
	}
	return false
}
