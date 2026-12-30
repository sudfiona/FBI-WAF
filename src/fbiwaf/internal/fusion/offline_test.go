package fusion

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestOfflinePolicyComparison(t *testing.T) {
	synthetic := true
	d := OfflineDataset{Version: "test-only", Provenance: "synthetic unit fixture", Synthetic: &synthetic,
		Cases: []OfflineCase{{ID: "weighted", Expected: "OBSERVE", Context: HTTPContext{TraceID: "t"},
			Results: []Result{{TraceID: "t", Source: ModuleRuleEngine, Verdict: Block, RiskLevel: RiskHigh, Confidence: .8,
				Evidences: []Evidence{{Confidence: .8, PayloadSnippet: "PRIVATE_PAYLOAD"}}}}},
			{ID: "clean", Expected: "ALLOW", Context: HTTPContext{TraceID: "clean"}}}}
	b, c := DefaultPolicy(), DefaultPolicy()
	c.ObserveThreshold = .2
	r, err := SimulatePolicies(d, b, c)
	if err != nil {
		t.Fatal(err)
	}
	if r.Changed != 1 || r.Labeled != 2 || r.BaselineMismatches != 1 || r.CandidateMismatches != 0 || r.CandidateCounts["OBSERVE"] != 1 {
		t.Fatalf("incorrect comparison: %+v", r)
	}
	encoded, _ := json.Marshal(r)
	if strings.Contains(string(encoded), "PRIVATE_PAYLOAD") {
		t.Fatal("simulation report leaked request evidence")
	}
	if d.Cases[0].Results[0].Evidences[0].Source != ModuleUnspecified {
		t.Fatal("simulation mutated caller evidence")
	}
	d.Cases[1].ID = d.Cases[0].ID
	if _, err = SimulatePolicies(d, b, c); err == nil {
		t.Fatal("duplicate case accepted")
	}
}

func TestOfflineMetadataAndProductionOverrides(t *testing.T) {
	synthetic := true
	d := OfflineDataset{Version: "test-only", Provenance: "synthetic unit fixture", Synthetic: &synthetic,
		Cases: []OfflineCase{{ID: "mirror", Expected: "OBSERVE", Context: HTTPContext{TraceID: "t", IsMirrorTraffic: true},
			Results: []Result{{TraceID: "t", Source: ModuleSemanticEngine, Verdict: Block, RiskLevel: RiskCritical, Confidence: .95,
				Evidences: []Evidence{{Confidence: .95}}}}}}}
	p := DefaultPolicy()
	r, err := SimulatePolicies(d, p, p)
	if err != nil || r.Rows[0].Candidate.Verdict != "OBSERVE" || r.CandidateMismatches != 0 {
		t.Fatalf("mirror override: %+v %v", r, err)
	}
	d.Synthetic = nil
	if _, err = SimulatePolicies(d, p, p); err == nil {
		t.Fatal("missing explicit provenance metadata accepted")
	}
}

func TestOfflineRejectsMalformedHits(t *testing.T) {
	synthetic := true
	p := DefaultPolicy()
	for _, result := range []Result{
		{Source: ModuleRuleEngine, Verdict: Block, Confidence: .9, RiskLevel: RiskHigh},
		{Source: ModuleUnspecified, Verdict: Allow},
		{Source: ModuleRuleEngine, Verdict: Allow, Diagnostics: []string{"module_protocol_error"}},
		{Source: ModuleRuleEngine, Verdict: Block, Confidence: .9, RiskLevel: RiskHigh, Evidences: []Evidence{{Confidence: 2}}},
	} {
		d := OfflineDataset{Version: "test", Provenance: "test fixture", Synthetic: &synthetic,
			Cases: []OfflineCase{{ID: "invalid", Context: HTTPContext{TraceID: "t"}, Results: []Result{result}, Expected: "ALLOW"}}}
		if _, err := SimulatePolicies(d, p, p); err == nil {
			t.Fatalf("malformed result was counted as a valid case: %+v", result)
		}
	}
}
