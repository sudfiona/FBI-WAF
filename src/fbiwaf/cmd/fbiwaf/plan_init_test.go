package main

import (
	"fbiwaf/internal/config"
	"testing"
)

func TestPlanTemplateLoadsEmbeddedRules(t *testing.T) {
	candidate, err := prepareRules(config.PlanDefault())
	if err != nil || candidate == nil {
		t.Fatalf("plan template rule load: %v", err)
	}
}
