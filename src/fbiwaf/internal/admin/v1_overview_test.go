package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/cc"
	"fbiwaf/internal/config"
	"fbiwaf/internal/fusion"
)

const overviewPath = "/api/v1/stats/overview"

func newOverviewTest(t *testing.T) (*Server, *v1TestRuntime) {
	t.Helper()
	s, rt := newV1Test(t)
	// These request tests do not dispatch webhooks. Stop the polling workers
	// before replacing optional runtime sources and before leaving a time bubble.
	s.Close()
	return s, rt
}

type overviewResponse struct {
	Version string           `json:"version"`
	Mode    config.Mode      `json:"mode"`
	Sites   int              `json:"sites"`
	Traffic map[string]int64 `json:"traffic"`
	CC      map[string]int64 `json:"cc"`
	Fusion  struct {
		Available bool           `json:"available"`
		Alerts    int            `json:"alerts"`
		Risks     map[string]int `json:"risk_counts"`
		Verdicts  map[string]int `json:"verdict_counts"`
		Types     map[string]int `json:"attack_types"`
		Storage   string         `json:"storage"`
		Scope     string         `json:"scope"`
	} `json:"fusion"`
	Metrics audit.RollingMetrics `json:"metrics"`
	QPS     *float64             `json:"qps"`
	P50     *int64               `json:"latency_p50_ms"`
	P95     *int64               `json:"latency_p95_ms"`
	P99     *int64               `json:"latency_p99_ms"`
}

func readOverview(t *testing.T, s *Server) (overviewResponse, map[string]json.RawMessage, string) {
	t.Helper()
	w := requestV1(s, http.MethodGet, overviewPath, "", s.rt.Config().Admin.APIToken, nil)
	assertEnvelope(t, w, http.StatusOK)
	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	var data overviewResponse
	if err := json.Unmarshal(envelope.Data, &data); err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(envelope.Data, &fields); err != nil {
		t.Fatal(err)
	}
	return data, fields, w.Body.String()
}

func overviewLogger(t *testing.T, rt *v1TestRuntime, capacity int) *audit.Logger {
	t.Helper()
	l, err := audit.New(t.TempDir(), 1, capacity, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	rt.logger = l
	return l
}

func TestV1OverviewAuthenticationAndMethodBoundary(t *testing.T) {
	s, rt := newOverviewTest(t)
	for _, token := range []string{"", "invalid-overview-token", rt.cfg.Admin.Secret} {
		w := requestV1(s, http.MethodGet, overviewPath, "", token, nil)
		assertEnvelope(t, w, http.StatusUnauthorized)
		var denied struct {
			Data any `json:"data"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &denied); err != nil || denied.Data != nil {
			t.Fatalf("denied overview exposed data: %s (%v)", w.Body.String(), err)
		}
	}
	r := httptest.NewRequest(http.MethodGet, overviewPath, nil)
	r.RemoteAddr = "127.0.0.1:32100"
	r.SetBasicAuth(rt.cfg.Admin.User, rt.cfg.Admin.Password)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	assertEnvelope(t, w, http.StatusOK)
	for name, expected := range map[string]string{"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer"} {
		if w.Header().Get(name) != expected {
			t.Errorf("%s = %q", name, w.Header().Get(name))
		}
	}
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodHead} {
		w = requestV1(s, method, overviewPath, "", rt.cfg.Admin.APIToken, nil)
		assertEnvelope(t, w, http.StatusMethodNotAllowed)
		if w.Header().Get("Allow") != http.MethodGet {
			t.Fatalf("Allow = %q", w.Header().Get("Allow"))
		}
	}
	rt.cfg.Admin.ManagementAllowedCIDR = []string{"192.0.2.0/24"}
	r = httptest.NewRequest(http.MethodGet, overviewPath, nil)
	r.RemoteAddr = "127.0.0.1:32100"
	r.Header.Set("Authorization", "Bearer "+rt.cfg.Admin.APIToken)
	r.Header.Set("X-Forwarded-For", "192.0.2.12")
	w = httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	assertEnvelope(t, w, http.StatusForbidden)
}

func TestV1OverviewEmptyAndUnavailableSources(t *testing.T) {
	for _, loggerAvailable := range []bool{false, true} {
		t.Run(map[bool]string{false: "unavailable", true: "empty"}[loggerAvailable], func(t *testing.T) {
			s, rt := newOverviewTest(t)
			rt.center, rt.engine = nil, nil
			if loggerAvailable {
				overviewLogger(t, rt, 8)
			}
			d, fields, body := readOverview(t, s)
			if !reflect.DeepEqual(d.Traffic, map[string]int64{"total": 0, "blocked": 0, "passed": 0}) || d.QPS != nil || d.P50 != nil || d.P95 != nil || d.P99 != nil {
				t.Fatalf("invented empty observations: %s", body)
			}
			for _, key := range []string{"qps", "latency_p50_ms", "latency_p95_ms", "latency_p99_ms"} {
				if string(fields[key]) != "null" {
					t.Fatalf("%s must be explicit null: %s", key, body)
				}
			}
			if d.Fusion.Available || d.Fusion.Alerts != 0 || len(d.Fusion.Risks) != 0 || len(d.Fusion.Verdicts) != 0 || len(d.Fusion.Types) != 0 || d.Fusion.Storage != "memory_bounded" || d.Fusion.Scope != "retained_alert_window" {
				t.Fatalf("invented fusion data: %s", body)
			}
			for _, key := range []string{"rules", "probe_ingress"} {
				if _, ok := fields[key]; ok {
					t.Fatalf("unavailable %s exposed: %s", key, body)
				}
			}
			_, hasMetrics := fields["metrics"]
			_, hasAudit := fields["audit"]
			if hasMetrics != loggerAvailable || hasAudit != loggerAvailable {
				t.Fatalf("source availability lost: %s", body)
			}
			if loggerAvailable && (d.Metrics.Total != 0 || d.Metrics.LatencySamples != 0 || d.Metrics.QPS != nil || d.Metrics.P95 != nil || d.Metrics.Coverage["window_events"] != float64(0)) {
				t.Fatalf("empty logger fabricated metrics: %s", body)
			}
		})
	}
}

type overviewCCRuntime struct {
	*v1TestRuntime
	manager *cc.Manager
}

func (rt *overviewCCRuntime) CCStats() (int64, int64, int64, int) { return rt.manager.Stats() }

func TestV1OverviewMapsRealRetainedSourcesWithoutRequestSecrets(t *testing.T) {
	synctest.Test(t, testOverviewMapsRealRetainedSourcesWithoutRequestSecrets)
}

func testOverviewMapsRealRetainedSourcesWithoutRequestSecrets(t *testing.T) {
	s, rt := newOverviewTest(t)
	l := overviewLogger(t, rt, 20)
	secret := "overview-private-request-canary"
	stamp := time.Now().Add(-time.Second)
	for _, ev := range []audit.Event{
		{Kind: audit.KindRequest, Time: stamp, Action: "deny", LatencyAvailable: true, Latency: 0},
		{Kind: audit.KindRequest, Time: stamp, Action: "observe", RawBlock: true, LatencyAvailable: true, Latency: 20},
		{Kind: audit.KindRequest, Time: stamp, Action: "logonly", LatencyAvailable: true, Latency: 40},
		{Kind: audit.KindRequest, Time: stamp, Action: "pass", Latency: 999},
		{Kind: "management", Time: stamp, Action: "deny", LatencyAvailable: true, Latency: 10000},
		{Time: stamp, Action: "pass", Method: "GET", URI: "/legacy"},
	} {
		ev.ID, ev.ClientIP, ev.Host = secret+"-id", "192.0.2.81", secret+".test"
		ev.URI, ev.ReqBody, ev.ResBody, ev.UA, ev.Upstream = "/?password="+secret, secret, secret, secret, "http://"+secret
		l.Write(ev)
	}
	m := cc.New(cc.Config{RPS: 1, Burst: 1, AutoBan: time.Minute, Secret: []byte(secret)})
	s.rt = &overviewCCRuntime{v1TestRuntime: rt, manager: m}
	ip := netip.MustParseAddr("192.0.2.82")
	// A verified challenge does not enter the rate bucket; a real active ban
	// produces a separate ban-hit counter without timing a fixed-second window.
	if got := m.Check(ip, m.IssueToken(ip, "overview-visitor"), true); got != cc.ChallengePass {
		t.Fatalf("challenge = %v", got)
	}
	if got := m.Check(ip, "", false); got != cc.Allow {
		t.Fatalf("first request = %v", got)
	}
	m.Ban(ip, time.Minute)
	if got := m.Check(ip, "", false); got != cc.Ban {
		t.Fatalf("ban = %v", got)
	}
	// Fake time freezes the manager's fixed-second bucket across both checks.
	m.SetConfig(cc.Config{RPS: 1, Burst: 1, AutoBan: time.Minute, Secret: []byte(secret)})
	other := netip.MustParseAddr("192.0.2.83")
	for i := 0; i < 2; i++ {
		m.Check(other, "", false)
	}
	limited, banned, passed, tracked := m.Stats()
	if limited != 1 || banned != 1 || passed != 1 || tracked != 2 {
		t.Fatalf("unexpected CC seed %d %d %d %d", limited, banned, passed, tracked)
	}
	for i, observe := range []bool{false, true} {
		p := fusion.DefaultPolicy()
		p.AutoBanTTLSec = 0
		p.ObserveOnly = observe
		req := fusion.HTTPContext{TraceID: secret + string(rune('a'+i)), SiteID: "demo", ClientIP: "192.0.2.84", Method: "POST", URI: "/login?password=" + secret, RawPath: "/login", RawBody: []byte(secret), Headers: map[string]string{"Authorization": "Bearer " + secret}, Cookies: map[string]string{"session": secret}}
		res := []fusion.Result{{Source: fusion.ModuleRuleEngine, RiskLevel: fusion.RiskHigh, Verdict: fusion.Block, Confidence: 1, Evidences: []fusion.Evidence{{Source: fusion.ModuleRuleEngine, AttackType: "sqli", Confidence: 1, PayloadSnippet: secret, Reason: secret, Extra: map[string]string{"private": secret}}}}}
		rt.center.DetectWithPolicy(context.Background(), req, p, res)
		if i == 0 {
			rt.center.DetectWithPolicy(context.Background(), req, p, res)
		}
	}
	alerts := rt.center.Alerts()
	counts := map[string]int64{}
	for _, alert := range alerts {
		counts[alert.TraceID] = alert.Count
	}
	if len(alerts) != 2 || counts[secret+"a"] != 2 || counts[secret+"b"] != 1 {
		t.Fatalf("real alerts did not aggregate: %+v", alerts)
	}
	if err := rt.center.MarkAlert(alerts[0].ID, "handled", secret); err != nil {
		t.Fatal(err)
	}
	d, fields, body := readOverview(t, s)
	if d.Version != config.Version || d.Mode != rt.cfg.Mode || d.Sites != 1 || !reflect.DeepEqual(d.Traffic, map[string]int64{"total": 6, "blocked": 3, "passed": 3}) {
		t.Fatalf("traffic/config mapping: %s", body)
	}
	if !reflect.DeepEqual(d.CC, map[string]int64{"limited": limited, "banned": banned, "challenge_passed": passed, "tracked_ips": int64(tracked)}) {
		t.Fatalf("CC mapping: %s", body)
	}
	if !d.Fusion.Available || d.Fusion.Alerts != 2 || !reflect.DeepEqual(d.Fusion.Risks, map[string]int{"4": 2}) || !reflect.DeepEqual(d.Fusion.Verdicts, map[string]int{"BLOCK": 1, "OBSERVE": 1}) || !reflect.DeepEqual(d.Fusion.Types, map[string]int{"sqli": 2}) {
		t.Fatalf("retained alerts must count rows/evidences, not repeated hits: %s", body)
	}
	if d.Metrics.Total != 4 || d.Metrics.Blocked != 2 || d.Metrics.Observed != 1 || d.Metrics.Passed != 1 || d.Metrics.Excluded != 2 || d.Metrics.LatencySamples != 3 || d.QPS == nil || *d.QPS != 4.0/60 || d.P50 == nil || *d.P50 != 20 || d.P95 == nil || *d.P95 != 40 || d.P99 == nil || *d.P99 != 40 {
		t.Fatalf("retained request metric mapping: %s", body)
	}
	if !reflect.DeepEqual(d.QPS, d.Metrics.QPS) || !reflect.DeepEqual(d.P50, d.Metrics.P50) || !reflect.DeepEqual(d.P95, d.Metrics.P95) || !reflect.DeepEqual(d.P99, d.Metrics.P99) {
		t.Fatalf("top-level metric aliases differ: %s", body)
	}
	wantRules, _ := json.Marshal(rt.engine.Stats())
	if string(fields["rules"]) != string(wantRules) || len(fields["probe_ingress"]) == 0 {
		t.Fatalf("actual runtime source missing: %s", body)
	}
	for _, value := range []string{secret, "192.0.2.81", "192.0.2.82", "192.0.2.84", "Authorization", "req_body", "res_body", "payload_snippet", "stack_trace"} {
		if strings.Contains(body, value) {
			t.Errorf("overview leaked %q: %s", value, body)
		}
	}
}

func TestV1OverviewExactRollingWindowAndRingEviction(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, rt := newOverviewTest(t)
		l := overviewLogger(t, rt, 5)
		now := time.Now()
		for _, ev := range []audit.Event{
			{Time: now.Add(-time.Second), Kind: audit.KindRequest, Action: "deny", LatencyAvailable: true, Latency: 999}, // evicted
			{Time: now.Add(-time.Minute - time.Nanosecond), Kind: audit.KindRequest, Action: "deny", LatencyAvailable: true, Latency: 888},
			{Time: now.Add(-time.Minute), Kind: audit.KindRequest, Action: "pass", LatencyAvailable: true, Latency: 0},
			{Time: now.Add(-time.Nanosecond), Kind: audit.KindRequest, Action: "observe"},
			{Time: now, Kind: audit.KindRequest, Action: "deny", LatencyAvailable: true, Latency: 777},
			{Time: now.Add(time.Second), Kind: audit.KindRequest, Action: "deny", LatencyAvailable: true, Latency: 666},
		} {
			l.Write(ev)
		}
		d, _, body := readOverview(t, s)
		if d.Metrics.Total != 2 || d.Metrics.Passed != 1 || d.Metrics.Observed != 1 || d.Metrics.Blocked != 0 || d.Metrics.LatencySamples != 1 || d.P95 == nil || *d.P95 != 0 || d.QPS == nil || *d.QPS != 2.0/60 {
			t.Fatalf("[start,end) request boundary / retained ring: %s", body)
		}
		coverage := d.Metrics.Coverage
		for key, want := range map[string]any{"source": "in_memory_audit_ring", "scope": "local_process", "cluster_supported": false, "boundary": "[start,end)", "time_basis": "request_start", "window_seconds": float64(60), "ring_capacity": float64(5), "ring_evicted_lifetime": float64(1), "possibly_truncated": true, "memory_sampled": false, "window_events": float64(2), "window_audit_events": float64(2), "traffic_filter": "kind=request", "legacy_unmarked": "excluded", "latency_requires_available": true, "quantile_method": "nearest_rank"} {
			if coverage[key] != want {
				t.Errorf("coverage[%s]=%v want %v: %s", key, coverage[key], want, body)
			}
		}
		if d.Traffic["total"] != 6 || d.Traffic["blocked"] != 4 || d.Traffic["passed"] != 2 {
			t.Fatalf("lifetime totals lost evicted/out-of-window records: %s", body)
		}
	})
}

func TestV1OverviewRetainedAlertsAndDeletedSiteHistory(t *testing.T) {
	s, rt := newOverviewTest(t)
	clock := time.Unix(1800000000, 0)
	center := fusion.NewCenter(fusion.Options{AlertCapacity: 2, Now: func() time.Time { return clock }})
	t.Cleanup(center.Close)
	rt.center = center
	l := overviewLogger(t, rt, 8)
	token := rt.cfg.Admin.APIToken
	assertEnvelope(t, requestV1(s, "POST", "/api/v1/sites", `{"id":"retired","domain":"retired.test","upstream":"http://127.0.0.1:8080"}`, token, nil), 200)
	p := fusion.DefaultPolicy()
	p.AutoBanTTLSec = 0
	for i, attack := range []string{"evicted-attack", "sqli", "xss"} {
		clock = clock.Add(time.Second)
		req := fusion.HTTPContext{TraceID: attack, SiteID: "retired", ClientIP: "192.0.2.90", Method: "GET", URI: "/"}
		center.DetectWithPolicy(context.Background(), req, p, []fusion.Result{{Source: fusion.ModuleRuleEngine, Verdict: fusion.Block, RiskLevel: fusion.RiskHigh, Confidence: 1, Evidences: []fusion.Evidence{{Source: fusion.ModuleRuleEngine, AttackType: attack, Confidence: 1}}}})
		l.Write(audit.Event{Kind: audit.KindRequest, Time: time.Now().Add(-time.Second), Site: "retired", Action: "deny", LatencyAvailable: true, Latency: int64(i + 1)})
	}
	before, _, body := readOverview(t, s)
	if before.Sites != 2 || before.Fusion.Alerts != 2 || !reflect.DeepEqual(before.Fusion.Types, map[string]int{"sqli": 1, "xss": 1}) || before.Traffic["total"] != 3 {
		t.Fatalf("bounded alert retention: %s", body)
	}
	assertEnvelope(t, requestV1(s, "DELETE", "/api/v1/sites/retired", "", token, nil), 200)
	after, _, body := readOverview(t, s)
	if after.Sites != 1 || !reflect.DeepEqual(after.Traffic, before.Traffic) || !reflect.DeepEqual(after.Fusion, before.Fusion) || after.Metrics.Total != 3 {
		t.Fatalf("site deletion changed real historical observations: %s", body)
	}
}
