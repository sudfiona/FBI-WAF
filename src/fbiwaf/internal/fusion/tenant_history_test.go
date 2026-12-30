package fusion

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"
	"time"
)

func tenantRequest(tenant, site, trace string) HTTPContext {
	req := testCtx()
	req.TenantID, req.SiteID, req.TraceID = tenant, site, trace
	return req
}

func tenantFinal(req HTTPContext, marker string) FinalVerdict {
	return FinalVerdict{TraceID: req.TraceID, SiteID: req.SiteID, Verdict: Observe, RiskLevel: RiskHigh, Evidences: []Evidence{{Source: ModuleRuleEngine, AttackType: marker, Confidence: 1}}}
}

func TestAlertTenantSnapshotNormalAndEmpty(t *testing.T) {
	for _, tenant := range []string{"tenant-a", ""} {
		t.Run("tenant="+tenant, func(t *testing.T) {
			c := NewCenter(Options{})
			defer c.Close()
			req := tenantRequest(tenant, "site", "trace")
			c.record(req, tenantFinal(req, "request"))
			id := c.Alerts()[0].ID
			req.TenantID = "mutated"
			a, ok := c.AlertByID(id)
			if !ok || a.TenantID != tenant {
				t.Fatalf("snapshot=%+v", a)
			}
			capture, ok := c.RequestByAlert(id)
			if !ok || capture.TenantID != tenant {
				t.Fatalf("capture=%+v present=%v", capture, ok)
			}
			var wire map[string]any
			raw, err := json.Marshal(a)
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(raw, &wire); err != nil {
				t.Fatal(err)
			}
			if value, ok := wire["tenant_id"]; !ok || value != tenant {
				t.Fatalf("tenant missing from JSON: %s", raw)
			}
		})
	}
}

func TestAlertSameTraceRejectsDifferentTenantUpdates(t *testing.T) {
	for _, tenants := range [][2]string{{"tenant-a", "tenant-b"}, {"", "tenant-a"}, {"tenant-a", ""}} {
		for _, expired := range []bool{false, true} {
			t.Run(tenants[0]+"_to_"+tenants[1]+"/expired="+map[bool]string{false: "false", true: "true"}[expired], func(t *testing.T) {
				now := time.Unix(100, 0)
				c := NewCenter(Options{Now: func() time.Time { return now }, AlertTTL: time.Minute})
				defer c.Close()
				req := tenantRequest(tenants[0], "site", "same-trace")
				c.record(req, tenantFinal(req, "old-owner"))
				before := c.Alerts()[0]
				capture, _ := c.RequestByAlert(before.ID)
				if expired {
					now = now.Add(2 * time.Minute)
				}
				other := req
				other.TenantID, other.URI = tenants[1], "/new-owner-secret"
				c.record(other, tenantFinal(other, "new-owner"))
				if id := c.RecordResponse(other, []Evidence{{AttackType: "response-secret", Confidence: 1}}, "new diagnostic"); id != "" {
					t.Fatalf("conflicting response accepted: %s", id)
				}
				after := c.Alerts()
				if len(after) != 1 || !reflect.DeepEqual(before, after[0]) {
					t.Fatalf("ownership/evidence changed: before=%+v after=%+v", before, after)
				}
				got, ok := c.RequestByAlert(before.ID)
				if !ok || !reflect.DeepEqual(capture, got) {
					t.Fatalf("capture overwritten: %+v", got)
				}
			})
		}
	}
}

func TestAlertSameTraceSameScopeMergesAndDifferentSiteSeparates(t *testing.T) {
	c := NewCenter(Options{})
	defer c.Close()
	req := tenantRequest("tenant-a", "site-a", "same-trace")
	c.record(req, tenantFinal(req, "first"))
	first := c.Alerts()[0]
	c.record(req, tenantFinal(req, "second"))
	if got := c.Alerts()[0]; got.ID != first.ID || got.Count != 2 || len(got.Evidences) != 2 || got.TenantID != req.TenantID {
		t.Fatalf("same scope did not merge: %+v", got)
	}
	other := tenantRequest("tenant-b", "site-b", req.TraceID)
	c.record(other, tenantFinal(other, "other-site"))
	if got := c.Alerts(); len(got) != 2 {
		t.Fatalf("sites merged: %+v", got)
	}
	for _, a := range c.Alerts() {
		got, ok := c.RequestByAlert(a.ID)
		if !ok || got.TenantID != a.TenantID || got.SiteID != a.SiteID {
			t.Fatalf("capture crossed scope: alert=%+v capture=%+v", a, got)
		}
	}
}

func TestResponseOnlyAlertRetainsTenantSnapshot(t *testing.T) {
	c := NewCenter(Options{})
	defer c.Close()
	req := tenantRequest("tenant-a", "site", "response-only")
	id := c.RecordResponse(req, nil, "scan skipped")
	a, ok := c.AlertByID(id)
	if !ok || a.TenantID != req.TenantID {
		t.Fatalf("response ownership=%+v", a)
	}
	if capture, ok := c.RequestByAlert(id); !ok || capture.TenantID != req.TenantID {
		t.Fatalf("response capture ownership=%+v present=%v", capture, ok)
	}
}

func TestTenantTraceConflictSurvivesIndependentCacheEviction(t *testing.T) {
	c := NewCenter(Options{RequestCapacity: 1})
	defer c.Close()
	req := tenantRequest("tenant-a", "site", "trace")
	c.record(req, tenantFinal(req, "original"))
	original := c.Alerts()[0]
	filler := tenantRequest("tenant-a", "site", "filler")
	c.record(filler, FinalVerdict{Verdict: Allow})
	if _, ok := c.RequestByAlert(original.ID); ok {
		t.Fatal("capture not evicted")
	}
	req.TenantID = "tenant-b"
	c.record(req, tenantFinal(req, "new-owner"))
	if _, ok := c.RequestByAlert(original.ID); ok {
		t.Fatal("reused capture attached to old alert")
	}
	if id := c.RecordResponse(req, nil, "conflict"); id != "" {
		t.Fatal("response bypassed alert guard")
	}
	if a, _ := c.AlertByID(original.ID); !reflect.DeepEqual(a, original) {
		t.Fatal("old alert changed")
	}
}

func TestAlertCaptureAndFeedbackRejectMismatchedRetainedTenant(t *testing.T) {
	c := NewCenter(Options{})
	defer c.Close()
	req := tenantRequest("tenant-a", "site", "trace")
	c.record(req, tenantFinal(req, "original"))
	id := c.Alerts()[0].ID
	// Simulate an older inconsistent cache, independently of the write guards.
	req.TenantID = "tenant-b"
	c.requests[banKey(req.SiteID, req.TraceID)] = req
	if _, ok := c.RequestByAlert(id); ok {
		t.Fatal("cross-tenant capture returned")
	}
	if _, err := c.MarkFalsePositive(id); err == nil {
		t.Fatal("cross-tenant capture became a feedback sample")
	}
	if len(c.Samples()) != 0 || len(c.allows) != 0 {
		t.Fatal("conflicting capture granted sample allow")
	}
}

func TestAsyncEventTenantRemainsUnknownAndCannotMergeIntoGatewayAlert(t *testing.T) {
	c := NewCenter(Options{})
	defer c.Close()
	p := testPolicy()
	p.AutoBanTTLSec = 0
	if err := c.SetPolicy("site", p); err != nil {
		t.Fatal(err)
	}
	e := Event{SiteID: "site", TraceID: "wire-trace", ClientIP: "192.0.2.1", Source: ModuleRASP, RiskLevel: RiskHigh, HookType: "exec"}
	outcome := c.ReportEvent(e)
	a, ok := c.AlertByID(outcome.AlertID)
	if !outcome.Accepted || !ok || a.TenantID != "" {
		t.Fatalf("async tenant inferred: outcome=%+v alert=%+v", outcome, a)
	}
	req := tenantRequest("tenant-a", "site", "event:"+e.ClientIP)
	c.record(req, tenantFinal(req, "gateway"))
	if got := c.Alerts(); len(got) != 1 || got[0].TenantID != "" || got[0].Count != 1 {
		t.Fatalf("async alert promoted: %+v", got)
	}
	// Repeating the exact async synthetic key must not promote the old empty
	// tenant alert to a gateway tenant or append evidence to it.
	outcome = c.ReportEvent(e)
	if !outcome.Accepted || outcome.AlertID != a.ID {
		t.Fatalf("event no longer resolves to its own unknown-tenant alert: %+v", outcome)
	}
	if got, ok := c.AlertByID(a.ID); !ok || got.TenantID != "" || got.Count != 2 {
		t.Fatalf("async event tenant changed: %+v present=%v", got, ok)
	}
	for _, alert := range c.Alerts() {
		if alert.SiteID == req.SiteID && alert.TenantID != "" {
			t.Fatalf("gateway tenant alert appeared from unknown event: %+v", alert)
		}
	}
}

func TestAsyncEventDoesNotResolveOrTrainCollidingWireTraceCapture(t *testing.T) {
	c := NewCenter(Options{})
	p := testPolicy()
	p.AutoBanTTLSec = 0
	if err := c.SetPolicy("site", p); err != nil {
		t.Fatal(err)
	}
	req := tenantRequest("", "site", "wire-collision")
	c.record(req, tenantFinal(req, "gateway"))
	e := Event{SiteID: req.SiteID, TraceID: req.TraceID, ClientIP: req.ClientIP, Source: ModuleRASP, RiskLevel: RiskHigh, HookType: "exec"}
	outcome := c.ReportEvent(e)
	if !outcome.Accepted || outcome.AlertID == "" {
		t.Fatalf("event rejected: %+v", outcome)
	}
	requestAlertID := ""
	for _, alert := range c.Alerts() {
		if alert.TenantID == "" && alert.captureTraceID == req.TraceID {
			requestAlertID = alert.ID
		}
	}
	if requestAlertID == "" {
		t.Fatal("request alert missing")
	}
	if _, ok := c.RequestByAlert(outcome.AlertID); ok {
		t.Fatal("async alert was linked to gateway capture by colliding wire trace")
	}
	if _, err := c.MarkFalsePositive(outcome.AlertID); err == nil {
		t.Fatal("async alert trained from colliding capture")
	}
	if got, ok := c.RequestByAlert(requestAlertID); !ok || got.TraceID != req.TraceID {
		t.Fatalf("gateway capture lost: %+v present=%v", got, ok)
	}
	if len(c.Samples()) != 0 {
		t.Fatal("async event created a feedback sample")
	}
	c.Close()
}

func TestTenantFeedbackAllowDoesNotCrossTenantAfterRestart(t *testing.T) {
	opts := Options{FeedbackDir: t.TempDir()}
	c := NewCenter(opts)
	req := tenantRequest("tenant-a", "reused-site", "old-trace")
	p := testPolicy()
	p.AutoBanTTLSec = 0
	outputs := []Result{result(ModuleSemanticEngine, .95, RiskHigh)}
	outputs[0].TraceID = req.TraceID
	c.DetectWithPolicy(context.Background(), req, p, outputs)
	if _, err := c.MarkFalsePositive(c.Alerts()[0].ID); err != nil {
		c.Close()
		t.Fatal(err)
	}
	c.Close()
	c = NewCenter(opts)
	defer c.Close()
	if got := c.Samples(); len(got) != 1 || got[0].Context.TenantID != "tenant-a" {
		t.Fatalf("snapshot not recovered: %+v", got)
	}
	req.TraceID = "new-trace"
	outputs[0].TraceID = req.TraceID
	if got := c.DetectWithPolicy(context.Background(), req, p, outputs); got.Verdict != Allow {
		t.Fatalf("same-tenant allow not recovered: %+v", got)
	}
	req.TenantID = "tenant-b"
	outputs[0].TraceID = req.TraceID
	if got := c.DetectWithPolicy(context.Background(), req, p, outputs); got.Verdict != Block {
		t.Fatalf("old tenant allow leaked after restart: %+v", got)
	}
}
