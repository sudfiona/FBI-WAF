package fusion

import (
	"context"
	"slices"
	"testing"
	"time"
)

func TestExpectedRemotePolicyInitialOutageAndRecovery(t *testing.T) {
	now := time.Unix(1700000000, 0)
	c := NewCenter(Options{Now: func() time.Time { return now }})
	defer c.Close()
	p := DefaultPolicy()
	p.EnableSemantic, p.EnableRuleEngine, p.EnableCMSHarden, p.EnableBotCC = false, true, false, false
	if err := c.SetPolicy("site-a", p); err != nil {
		t.Fatal(err)
	}
	if err := c.ExpectRemotePolicy("site-a"); err != nil {
		t.Fatal(err)
	}
	if c.Policy("site-a").BlockThreshold != p.BlockThreshold || c.PolicyStale("site-a") {
		t.Fatal("expectation discarded local policy or marked it stale immediately")
	}
	now = now.Add(10 * time.Minute)
	if c.PolicyStale("site-a") {
		t.Fatal("grace period expired at boundary")
	}
	if err := c.ExpectRemotePolicy("site-a"); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Nanosecond)
	if !c.PolicyStale("site-a") || c.PolicyStale("site-b") {
		t.Fatal("initial outage was not scoped and stale after grace period")
	}
	req := HTTPContext{TraceID: "initial-outage", SiteID: "site-a", ClientIP: "192.0.2.1", Method: "GET", URI: "/"}
	f := c.Detect(context.Background(), req, []Result{{TraceID: req.TraceID, Source: ModuleRuleEngine, Verdict: Block, RiskLevel: RiskHigh, Confidence: 1, Evidences: []Evidence{{AttackType: "sqli", Confidence: 1, PayloadSnippet: "select"}}}})
	if f.Verdict != Observe || !slices.Contains(f.Diagnostics, "policy_stale") {
		t.Fatalf("stale policy must observe: %+v", f)
	}
	p.BlockThreshold = 1.1
	if err := c.SetRemotePolicy("site-a", 42, p); err != nil {
		t.Fatal(err)
	}
	if c.PolicyStale("site-a") || c.PolicyRevision("site-a") != 42 || c.Policy("site-a").BlockThreshold != 1.1 {
		t.Fatal("first remote policy did not recover")
	}
	now = now.Add(9 * time.Minute)
	if err := c.ExpectRemotePolicy("site-a"); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Minute)
	if !c.PolicyStale("site-a") {
		t.Fatal("repeated expectation refreshed successful synchronization")
	}
	if err := c.ExpectRemotePolicy(""); err == nil {
		t.Fatal("empty site expectation accepted")
	}
}
