package fusion

import (
	"testing"
	"time"
)

func TestIngressFloodCannotAcknowledgeInvalidEvents(t *testing.T) {
	now := time.Unix(1800000000, 0)
	c := NewCenter(Options{Now: func() time.Time { return now }})
	defer c.Close()
	if err := c.Heartbeat(Probe{ID: "registered", SiteID: "site-a"}); err != nil {
		t.Fatal(err)
	}
	if err := c.Heartbeat(Probe{ID: "foreign", SiteID: "site-b"}); err != nil {
		t.Fatal(err)
	}
	e := Event{SiteID: "site-a", ProbeID: "registered", TraceID: "trace", Source: ModuleRASP, RiskLevel: RiskHigh, HookType: "exec", IsMirrorTraffic: true}
	for i := 0; i < 200; i++ {
		if out := c.ReportIngressEvent(e); !out.Accepted {
			t.Fatal(out)
		}
	}
	before := c.EventIngressStats()["probe_flood_sampled"]
	for _, mutate := range []func(*Event){
		func(e *Event) { e.ProbeID = "unregistered" },
		func(e *Event) { e.ProbeID = "foreign" },
		func(e *Event) { e.Source = ModuleSemanticEngine },
		func(e *Event) { e.TraceID = "" },
		func(e *Event) { e.RiskLevel = RiskLevel(99) },
		func(e *Event) { e.OccurredAt = now.Add(-time.Hour - time.Second) },
		func(e *Event) { e.OccurredAt = now.Add(5*time.Minute + time.Second) },
	} {
		invalid := e
		mutate(&invalid)
		if out := c.ReportIngressEvent(invalid); out.Accepted {
			t.Fatalf("invalid event was acknowledged under flood: %+v", out)
		}
		if c.SubmitEvent(invalid) {
			t.Fatal("asynchronous ingress acknowledged an invalid event under flood")
		}
	}
	if got := c.EventIngressStats()["probe_flood_sampled"]; got != before {
		t.Fatal("rejected events consumed valid-site sampling quota")
	}
	if out := c.ReportIngressEvent(e); !out.Accepted || out.Reason != "probe_flood sampled" {
		t.Fatalf("valid overflow no longer follows sampling contract: %+v", out)
	}
}
