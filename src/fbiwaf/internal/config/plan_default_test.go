package config

import (
	"encoding/json"
	"testing"
)

func TestPlanDefaultRoundTripConservative(t *testing.T) {
	c := PlanDefault()
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	p := got.Sites[0].Fusion
	if got.Mode != ModeMonitor || p.DecisionProfile != "normalized-v1" || !p.ObserveOnly || p.EnableHIPS || p.EnableRASP || got.Subscribe.AutoApply || got.Evidence.Path == "" || got.Evidence.FailureMode != "limit" || got.Rules.BodyLimit != 16<<20 {
		t.Fatalf("unsafe default: %+v", got)
	}
	if Default().Sites != nil || Default().Mode != ModeBlock {
		t.Fatal("legacy default changed")
	}
}
