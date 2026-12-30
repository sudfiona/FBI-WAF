package fusion

import (
	"context"
	"strings"
	"testing"
)

func TestBoundedModuleDiagnosticsKeepValidEvidence(t *testing.T) {
	c := NewCenter(Options{})
	defer c.Close()
	p := DefaultPolicy()
	for _, kind := range []string{"valid", "wrong-source", "wrong-trace"} {
		t.Run(kind, func(t *testing.T) {
			c.Register(ModuleSemanticEngine, func(_ context.Context, h HTTPContext) (Result, error) {
				r := Result{TraceID: h.TraceID, Source: ModuleSemanticEngine, Verdict: Observe, RiskLevel: RiskMedium, Confidence: .6, Evidences: []Evidence{{AttackType: "ml_anomaly", Confidence: .6, Reason: "test"}}}
				for i := 0; i < 20; i++ {
					r.Diagnostics = append(r.Diagnostics, strings.Repeat("x", 300)+"\n")
				}
				if kind == "wrong-source" {
					r.Source = ModuleHIPS
				}
				if kind == "wrong-trace" {
					r.TraceID = "other"
				}
				return r, nil
			}, ModuleOptions{})
			f := c.DetectWithPolicy(context.Background(), HTTPContext{TraceID: "test"}, p, nil)
			if kind != "valid" {
				if len(f.Evidences) != 0 || len(f.Diagnostics) != 1 || !strings.Contains(f.Diagnostics[0], "protocol_error") {
					t.Fatal(f)
				}
				return
			}
			if len(f.Evidences) != 1 || len(f.Diagnostics) != 8 || f.Score != .24 {
				t.Fatal(f)
			}
			for _, d := range f.Diagnostics {
				if len(d) > 256 || strings.ContainsAny(d, "\r\n") {
					t.Fatal("unbounded diagnostic")
				}
			}
		})
	}
}
