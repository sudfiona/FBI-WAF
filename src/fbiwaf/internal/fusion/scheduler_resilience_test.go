package fusion

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestSemanticCircuitTenErrorsAndClockRecovery(t *testing.T) {
	now := time.Unix(100, 0)
	c := NewCenter(Options{Now: func() time.Time { return now }})
	defer c.Close()
	calls := 0
	if err := c.Register(ModuleSemanticEngine, func(context.Context, HTTPContext) (Result, error) {
		calls++
		return Result{}, errors.New("connection refused")
	}, ModuleOptions{}); err != nil {
		t.Fatal(err)
	}
	m := c.detectors[ModuleSemanticEngine]
	for i := 0; i < 10; i++ {
		_, d := m.run(context.Background(), HTTPContext{})
		if strings.Contains(d, "circuit_open") {
			t.Fatalf("opened before tenth error: %d", i)
		}
	}
	if _, d := m.run(context.Background(), HTTPContext{}); d != "semantic_circuit_open" || calls != 10 {
		t.Fatalf("diagnostic=%q calls=%d", d, calls)
	}
	now = now.Add(30 * time.Second)
	if _, d := m.run(context.Background(), HTTPContext{}); d == "semantic_circuit_open" || calls != 11 {
		t.Fatalf("did not reopen after cooldown: %q", d)
	}
}
func TestSemanticBudgetsAndCPUFallback(t *testing.T) {
	for _, tc := range []struct {
		mode       string
		overloaded bool
		budget     time.Duration
	}{{"low", false, 3 * time.Millisecond}, {"standard", false, 8 * time.Millisecond}, {"high", false, 25 * time.Millisecond}, {"high", true, 8 * time.Millisecond}} {
		t.Run(tc.mode+"/"+tc.budget.String(), func(t *testing.T) {
			c := NewCenter(Options{})
			defer c.Close()
			c.SetOverloaded(tc.overloaded)
			seen := make(chan time.Duration, 1)
			c.Register(ModuleSemanticEngine, func(ctx context.Context, _ HTTPContext) (Result, error) {
				d, _ := ctx.Deadline()
				seen <- time.Until(d)
				return Result{Verdict: Allow}, nil
			}, ModuleOptions{})
			p := DefaultPolicy()
			p.EnableSemantic = true
			p.SemanticMode = tc.mode
			_, diagnostics := c.detectModules(context.Background(), HTTPContext{}, p)
			got := <-seen
			if got <= 0 || got > tc.budget {
				t.Fatalf("budget got=%s want<=%s", got, tc.budget)
			}
			if tc.overloaded && !strings.Contains(strings.Join(diagnostics, ","), "resource_degrade") {
				t.Fatal(diagnostics)
			}
		})
	}
}
func TestModulePanicAndTimeoutFailOpen(t *testing.T) {
	c := NewCenter(Options{})
	defer c.Close()
	c.Register(ModuleRuleEngine, func(context.Context, HTTPContext) (Result, error) { panic("test") }, ModuleOptions{})
	if _, d := c.detectors[ModuleRuleEngine].run(context.Background(), HTTPContext{}); d != "rule_engine_error" {
		t.Fatal(d)
	}
	c.Register(ModuleSemanticEngine, func(ctx context.Context, _ HTTPContext) (Result, error) { <-ctx.Done(); return Result{}, ctx.Err() }, ModuleOptions{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, d := c.detectors[ModuleSemanticEngine].run(ctx, HTTPContext{}); d != "semantic_timeout" {
		t.Fatal(d)
	}
	if c.detectors[ModuleSemanticEngine].failures != 0 {
		t.Fatal("timeout counted as connection failure")
	}
}
func TestShrinkEvidenceCachesPreservesEnforcement(t *testing.T) {
	c := NewCenter(Options{RequestCapacity: 4, AlertCapacity: 4, SampleCapacity: 4})
	defer c.Close()
	c.AddManualBan("site", "192.0.2.1", 0, "manual")
	for _, id := range []string{"a", "b", "c", "d"} {
		c.record(HTTPContext{SiteID: "site", TraceID: id}, FinalVerdict{Verdict: Observe})
	}
	if removed := c.ShrinkEvidenceCaches(); removed != 4 {
		t.Fatalf("removed=%d", removed)
	}
	if len(c.requests) != 2 || len(c.Alerts()) != 2 || len(c.Bans()) != 1 {
		t.Fatal("cache shrink corrupted state")
	}
}
