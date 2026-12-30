package fusion

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestT09AndT13EventsCoolingAndDedup(t *testing.T) {
	now := time.Unix(100, 0)
	c := NewCenter(Options{Now: func() time.Time { return now }, BanCooldown: time.Minute})
	defer c.Close()
	p := testPolicy()
	_ = c.SetPolicy("s-1", p)
	_ = c.Heartbeat(Probe{ID: "probe-test", SiteID: "s-1", Runtime: "test"})
	e := Event{TraceID: "event-1", ProbeID: "probe-test", SiteID: "s-1", ClientIP: "192.0.2.8", Source: ModuleRASP, RiskLevel: RiskCritical, HookType: "sql.exec"}
	o := c.ReportRASP(e)
	if !o.Accepted || !o.Banned || len(c.Bans()) != 1 {
		t.Fatalf("event: %+v bans=%+v", o, c.Bans())
	}
	e.TraceID = "event-2"
	o = c.ReportRASP(e)
	if !o.Accepted || o.Banned || o.Reason != "ban TTL refreshed" {
		t.Fatalf("cooldown: %+v", o)
	}
	if len(c.Alerts()) != 1 || c.Alerts()[0].Count != 2 {
		t.Fatalf("dedup: %+v", c.Alerts())
	}
	if got := c.Bans()[0].ExpiresAt; !got.Equal(now.Add(time.Duration(p.AutoBanTTLSec) * time.Second)) {
		t.Fatalf("repeated event did not refresh TTL: %v", got)
	}
}

func TestProbeEventsAggregatePerSiteAndClientIP(t *testing.T) {
	c := NewCenter(Options{})
	defer c.Close()
	p := testPolicy()
	_ = c.SetPolicy("s-1", p)
	_ = c.Heartbeat(Probe{ID: "probe-test", SiteID: "s-1", Runtime: "test"})
	for _, ip := range []string{"192.0.2.8", "192.0.2.9"} {
		c.ReportRASP(Event{TraceID: "distinct-trace", ProbeID: "probe-test", SiteID: "s-1", ClientIP: ip, RiskLevel: RiskHigh, HookType: "sql.exec"})
	}
	alerts := c.Alerts()
	if len(alerts) != 2 {
		t.Fatalf("different clients merged into one alert: %+v", alerts)
	}
	seen := map[string]bool{}
	for _, a := range alerts {
		seen[a.ClientIP] = true
	}
	if !seen["192.0.2.8"] || !seen["192.0.2.9"] {
		t.Fatalf("client identity missing from alerts: %+v", alerts)
	}
}

func TestT10AndT18EventMirrorAndCapacity(t *testing.T) {
	now := time.Unix(100, 0)
	c := NewCenter(Options{Now: func() time.Time { return now }, BanCapacity: 1})
	defer c.Close()
	p := testPolicy()
	_ = c.SetPolicy("s-1", p)
	_ = c.Heartbeat(Probe{ID: "probe-test", SiteID: "s-1", Runtime: "test"})
	e := Event{TraceID: "mirror", ProbeID: "probe-test", SiteID: "s-1", ClientIP: "192.0.2.8", RiskLevel: RiskCritical, IsMirrorTraffic: true}
	o := c.ReportRASP(e)
	if o.Banned || len(c.Bans()) != 0 {
		t.Fatalf("mirror event banned: %+v", o)
	}
	e.IsMirrorTraffic = false
	e.TraceID = "a"
	if !c.ReportRASP(e).Banned {
		t.Fatal("first ban not added")
	}
	e.ClientIP = "192.0.2.9"
	o = c.ReportRASP(e)
	if o.Banned || o.Reason != "automatic blacklist capacity reached" {
		t.Fatalf("capacity: %+v", o)
	}
}

func TestT11FalsePositiveSampleAndExactAllow(t *testing.T) {
	c := NewCenter(Options{})
	defer c.Close()
	p := testPolicy()
	_ = c.SetPolicy("s-1", p)
	ctx := testCtx()
	ctx.Headers = map[string]string{"Authorization": "Bearer secret", "Cookie": "session=secret", "X-Test": "kept"}
	ctx.Cookies = map[string]string{"session": "secret"}
	ctx.URI = "/login?access_token=abc&name=alice"
	ctx.Headers["Content-Type"] = "application/json"
	ctx.RawBody = []byte(`{"username":"alice","password":"secret123","nested":{"api_key":"key"}}`)
	ctx.DecodedParams = map[string]string{"user": "alice", "access_token": "secret-token", "client_secret": "secret-value"}
	r := result(ModuleSemanticEngine, .95, RiskHigh)
	f := c.DetectWithPolicy(context.Background(), ctx, p, []Result{r})
	if f.Verdict != Block {
		t.Fatal(f)
	}
	a := c.Alerts()[0]
	sample, err := c.MarkFalsePositive(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if sample.Label != "benign" || len(c.Samples()) != 1 {
		t.Fatalf("sample: %+v", sample)
	}
	if _, ok := sample.Context.Headers["Authorization"]; ok || len(sample.Context.Cookies) != 0 || sample.Context.Headers["X-Test"] != "kept" {
		t.Fatalf("sample credentials not sanitized: %+v", sample.Context)
	}
	if strings.Contains(sample.Context.URI, "abc") || strings.Contains(string(sample.Context.RawBody), "secret123") || strings.Contains(string(sample.Context.RawBody), "\"key\"") {
		t.Fatalf("sensitive fields not scrubbed: %+v", sample.Context)
	}
	if sample.Context.DecodedParams["username"] != "alice" || sample.Context.DecodedParams["access_token"] != "" || sample.Context.DecodedParams["client_secret"] != "" {
		t.Fatalf("sensitive decoded parameters not scrubbed: %+v", sample.Context.DecodedParams)
	}
	f = c.DetectWithPolicy(context.Background(), ctx, p, []Result{r})
	if f.Verdict != Allow || f.BlockReason != "temporary sample allow rule" {
		t.Fatalf("allow feedback: %+v", f)
	}
	other := ctx
	other.URI = "/different"
	f = c.DetectWithPolicy(context.Background(), other, p, []Result{r})
	if f.Verdict != Block {
		t.Fatalf("allow was too broad: %+v", f)
	}
}

func TestSampleSplitUsesOriginalFingerprintDespiteSanitization(t *testing.T) {
	c := NewCenter(Options{})
	defer c.Close()
	req := testCtx()
	req.Headers = map[string]string{"Content-Type": "application/json"}
	req.RawBody = []byte(`{"username":"alice","password":"do-not-retain"}`)
	req.DecodedParams = map[string]string{"password": "do-not-retain"}
	if _, err := c.AddSample(req, "benign", "", "analyst", "train"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.AddSample(req, "malicious", "sql", "analyst", "test"); err == nil || !strings.Contains(err.Error(), "train/test separation required") {
		t.Fatalf("same credential-bearing request crossed train/test split: %v", err)
	}
	if got := c.Samples()[0]; got.Fingerprint != "" || strings.Contains(string(got.Context.RawBody), "do-not-retain") {
		t.Fatalf("private fingerprint or credentials leaked from Samples(): %+v", got)
	}
}

func TestT14CachedPolicyAndT18BanCapacityKeepsManual(t *testing.T) {
	now := time.Unix(100, 0)
	c := NewCenter(Options{Now: func() time.Time { return now }, BanCapacity: 1})
	defer c.Close()
	p := testPolicy()
	_ = c.SetPolicy("s-1", p)
	_ = c.Heartbeat(Probe{ID: "probe-test", SiteID: "s-1", Runtime: "test"})
	if c.Policy("s-1").BlockThreshold != p.BlockThreshold {
		t.Fatal("cached snapshot lost")
	}
	_ = c.Heartbeat(Probe{ID: "probe-test", SiteID: "s-1", Runtime: "test"})
	if !c.ReportRASP(Event{TraceID: "fill", ProbeID: "probe-test", SiteID: "s-1", ClientIP: "192.0.2.10", RiskLevel: RiskCritical, HookType: "fill"}).Banned {
		t.Fatal("automatic capacity fixture not installed")
	}
	_ = c.AddManualBan("", "192.0.2.11", 0, "manual")
	f := c.DetectWithPolicy(context.Background(), testCtx(), p, []Result{result(ModuleSemanticEngine, .99, RiskCritical)})
	if f.Verdict != Block || !contains(f.Diagnostics, "automatic blacklist capacity reached") {
		t.Fatalf("capacity decision: %+v", f)
	}
	manualFound := false
	for _, b := range c.Bans() {
		if b.Manual && b.IP == "192.0.2.11" {
			manualFound = true
		}
	}
	if !manualFound {
		t.Fatalf("manual ban lost: %+v", c.Bans())
	}
}

func TestProbeHeartbeatModeAndOfflineSafety(t *testing.T) {
	now := time.Unix(100, 0)
	c := NewCenter(Options{Now: func() time.Time { return now }})
	defer c.Close()
	p := testPolicy()
	_ = c.SetPolicy("s-1", p)
	probe := Probe{ID: "p1", SiteID: "s-1", Runtime: "go", Mode: "block", BlockEnabled: true, Online: true}
	if err := c.Heartbeat(probe); err != nil {
		t.Fatal(err)
	}
	if c.ProbeCanBlock("p1") {
		t.Fatal("client heartbeat was allowed to enable blocking")
	}
	if err := c.SetProbeMode("p1", "block"); err != nil {
		t.Fatal(err)
	}
	if err := c.Heartbeat(probe); err != nil {
		t.Fatal(err)
	}
	if !c.ProbeCanBlock("p1") {
		t.Fatal("server block-mode was not retained on heartbeat")
	}
	now = now.Add(ProbeHeartbeatTTL + time.Second)
	if c.ProbeCanBlock("p1") {
		t.Fatal("offline probe retained blocking")
	}
}

func TestT15ResponseMaskingAndT17HighConfidenceCMS(t *testing.T) {
	r := ScanResponse(HTTPResponseContext{TraceID: "r", Body: []byte("call 13800138000 and 11010519491231002X"), EnableMaskSensitive: true})
	if len(r.Evidences) != 2 || string(r.MaskedBody) == string([]byte("call 13800138000 and 11010519491231002X")) {
		t.Fatalf("mask result: %+v body=%s", r, string(r.MaskedBody))
	}
	f := Merge(testCtx(), testPolicy(), []Result{result(ModuleCMSHarden, .95, RiskCritical)})
	if f.Verdict != Block {
		t.Fatalf("CMS high confidence: %+v", f)
	}
}

func TestAsyncQueueBoundAndClose(t *testing.T) {
	c := NewCenter(Options{EventQueueSize: 1})
	c.Close()
	if c.SubmitEvent(Event{TraceID: "x"}) {
		t.Fatal("submit accepted after close")
	}
}

func TestEventWhitelistAndProbeServerOwnedMode(t *testing.T) {
	c := NewCenter(Options{})
	defer c.Close()
	p := testPolicy()
	p.SiteWhitelistPath = []string{"/health"}
	_ = c.SetPolicy("s-1", p)
	o := c.ReportRASP(Event{TraceID: "white", SiteID: "s-1", ClientIP: "192.0.2.88", RiskLevel: RiskCritical, HookType: "exec", Path: "/health"})
	if o.Banned || len(c.Bans()) != 0 {
		t.Fatalf("whitelist event created a ban: %+v", o)
	}
	_ = c.Heartbeat(Probe{ID: "probe", SiteID: "s-1", Mode: "block", BlockEnabled: true})
	if mode, online := c.ProbeMode("probe"); !online || mode != "alert" {
		t.Fatalf("client controlled mode: %s %v", mode, online)
	}
}

func TestManualBlacklistCapacityIsBounded(t *testing.T) {
	c := NewCenter(Options{BanCapacity: 1, AlertCapacity: 1})
	defer c.Close()
	if err := c.AddManualBan("", "192.0.2.1", 0, "one"); err != nil {
		t.Fatal(err)
	}
	if err := c.AddManualBan("", "192.0.2.2", 0, "two"); err != nil {
		t.Fatal(err)
	}
	if err := c.AddManualBan("", "192.0.2.3", 0, "three"); err == nil {
		t.Fatal("manual ban capacity was not enforced")
	}
}

func TestRecordResponseAppendsEvidenceWithoutReverdictOrBan(t *testing.T) {
	c := NewCenter(Options{})
	defer c.Close()
	p := testPolicy()
	_ = c.SetPolicy("s-1", p)
	req := testCtx()
	f := c.DetectWithPolicy(context.Background(), req, p, []Result{result(ModuleSemanticEngine, .2, RiskLow)})
	if f.Verdict != Allow {
		t.Fatal(f)
	}
	id := c.RecordResponse(req, []Evidence{{AttackType: "sensitive_leak", Confidence: .8, PayloadSnippet: "redacted"}}, "response scan")
	if id == "" || len(c.Bans()) != 0 {
		t.Fatalf("response recording side effect: id=%q bans=%+v", id, c.Bans())
	}
	alerts := c.Alerts()
	if len(alerts) != 1 || alerts[0].Verdict != Allow || len(alerts[0].Evidences) != 1 || alerts[0].Diagnostics[0] != "response scan" {
		t.Fatalf("response evidence aggregate: %+v", alerts)
	}
}
