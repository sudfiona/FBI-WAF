package admin

import (
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"fbiwaf/internal/audit"
)

func TestV1ManagedRuleLifecycleAndRejectedChange(t *testing.T) {
	s, rt := newV1Test(t)
	base := filepath.Join(t.TempDir(), "base.conf")
	if err := os.WriteFile(base, []byte("# operator rules\n"), 0600); err != nil {
		t.Fatal(err)
	}
	rt.cfg.Rules.Files = []string{base}
	token := rt.cfg.Admin.APIToken
	content := `SecRule ARGS "@contains attack" "id:1000001,phase:2,deny,msg:'test'"`
	body, _ := json.Marshal(map[string]any{"id": "1000001", "content": content})
	assertEnvelope(t, requestV1(s, "POST", "/api/v1/rules", string(body), token, nil), 200)
	managed := filepath.Join(filepath.Dir(base), "v1-1000001.conf")
	before, err := os.ReadFile(managed)
	if err != nil {
		t.Fatal(err)
	}
	assertEnvelope(t, requestV1(s, "PUT", "/api/v1/rules/1000001", `{"content":"SecRule broken"}`, token, nil), 400)
	after, _ := os.ReadFile(managed)
	if string(before) != string(after) {
		t.Fatal("rejected rule changed disk")
	}
	assertEnvelope(t, requestV1(s, "PUT", "/api/v1/rules/1000001", `{"enabled":false}`, token, nil), 200)
	if len(rt.engine.DisabledIDs()) != 1 {
		t.Fatal("rule not disabled")
	}
	assertEnvelope(t, requestV1(s, "DELETE", "/api/v1/rules/1000001", "", token, nil), 200)
	if _, err := os.Stat(managed); !os.IsNotExist(err) {
		t.Fatalf("managed file not deleted: %v", err)
	}
	for _, row := range rt.engine.Items("", "", 0) {
		if row.ID == "1000001" {
			t.Fatal("deleted rule remains active")
		}
	}
}

func TestV1ConcurrentPolicyOverlaysPreserveBothFields(t *testing.T) {
	s, rt := newV1Test(t)
	start := make(chan struct{})
	codes := make(chan int, 2)
	var wg sync.WaitGroup
	for _, body := range []string{`{"enable_bot_cc":false}`, `{"enable_cms_harden":false}`} {
		wg.Add(1)
		go func(body string) {
			defer wg.Done()
			<-start
			codes <- requestV1(s, "PUT", "/api/v1/sites/demo/policy", body, rt.cfg.Admin.APIToken, nil).Code
		}(body)
	}
	close(start)
	wg.Wait()
	close(codes)
	for code := range codes {
		if code != 200 {
			t.Fatalf("policy update status %d", code)
		}
	}
	p := rt.Config().Sites[0].Fusion
	if p.EnableBotCC || p.EnableCMSHarden {
		t.Fatalf("concurrent overlay lost a field: %+v", p)
	}
}

func TestV1HIPSAuthenticationTimestampACKAndBatchDedupe(t *testing.T) {
	s, rt := newV1Test(t)
	u, _ := url.Parse("spiffe://fbiwaf/site/demo/probe/probe-1")
	cert := &x509.Certificate{URIs: []*url.URL{u}}
	token := rt.cfg.Admin.APIToken
	assertEnvelope(t, requestV1(s, "GET", "/api/v1/hips/events", "", "", cert), 401)
	assertEnvelope(t, requestV1(s, "GET", "/api/v1/hips/events", "", token, nil), 200)
	policy := rt.center.Policy("demo")
	policy.EnableHIPS = true
	if err := rt.center.SetPolicy("demo", policy); err != nil {
		t.Fatal(err)
	}
	assertEnvelope(t, requestV1(s, "POST", "/api/v1/rasp/heartbeat", `{"runtime":"php"}`, "", cert), 200)
	body := fmt.Sprintf(`{"event_id":"one","occurred_at":%d,"app_pid":"123","probe_id":"probe-1","trace_id":"hips-one","event_type":"file_write","path":"/tmp/test","risk_level":4}`, time.Now().Unix())
	assertEnvelope(t, requestV1(s, "POST", "/api/v1/hips/events", body, token, nil), 401)
	w := requestV1(s, "POST", "/api/v1/hips/events", body, "", cert)
	assertEnvelope(t, w, 200)
	if !strings.Contains(w.Body.String(), `"event_id":"one"`) || !strings.Contains(w.Body.String(), `"accepted":true`) {
		t.Fatalf("bad ACK %s", w.Body.String())
	}
	assertEnvelope(t, requestV1(s, "POST", "/api/v1/hips/events/batch", `{"events":[`+body+`]}`, "", cert), 200)
	if a := rt.center.Alerts(); len(a) != 1 || a[0].Count != 1 {
		t.Fatalf("duplicate reprocessed: %+v", a)
	}
	w = requestV1(s, "GET", "/api/v1/hips/events?site_id=demo", "", token, nil)
	assertEnvelope(t, w, 200)
	if !strings.Contains(w.Body.String(), "file_write") {
		t.Fatalf("HIPS event missing: %s", w.Body.String())
	}
	assertEnvelope(t, requestV1(s, "POST", "/api/v1/hips/events", `{"trace_id":"bad","event_type":"file_write","risk_level":4,"unknown":true}`, "", cert), 400)
}

func TestV1ProbeResourceOffModeAndIngressNoSideEffect(t *testing.T) {
	s, rt := newV1Test(t)
	u, _ := url.Parse("spiffe://fbiwaf/site/demo/probe/probe-off")
	cert := &x509.Certificate{URIs: []*url.URL{u}}
	assertEnvelope(t, requestV1(s, http.MethodPost, "/api/v1/rasp/heartbeat", `{"runtime":"java"}`, "", cert), 200)
	assertEnvelope(t, requestV1(s, http.MethodPut, "/api/v1/rasp/probes/probe-off", `{"mode":"off"}`, rt.cfg.Admin.APIToken, nil), 200)
	before := len(rt.center.Alerts())
	body := `{"event_id":"off-one","trace_id":"off-trace","event_type":"file_write","path":"/tmp/x","risk_level":5}`
	w := requestV1(s, http.MethodPost, "/api/v1/hips/events", body, "", cert)
	assertEnvelope(t, w, 200)
	if !strings.Contains(w.Body.String(), `"accepted":true`) || len(rt.center.Alerts()) != before {
		t.Fatalf("off probe was not accepted without side effects: %s", w.Body.String())
	}
}

func TestProbeBatchValidationIsAtomic(t *testing.T) {
	s, rt := newV1Test(t)
	u, _ := url.Parse("spiffe://fbiwaf/site/demo/probe/probe-batch")
	cert := &x509.Certificate{URIs: []*url.URL{u}}
	policy := rt.center.Policy("demo")
	policy.EnableHIPS = true
	if err := rt.center.SetPolicy("demo", policy); err != nil {
		t.Fatal(err)
	}
	assertEnvelope(t, requestV1(s, http.MethodPost, "/api/v1/rasp/heartbeat", `{"runtime":"linux"}`, "", cert), 200)
	body := `{"events":[{"event_id":"valid","trace_id":"batch-1","event_type":"file_write","risk_level":4,"client_ip":"192.0.2.1"},{"event_id":"invalid","trace_id":"batch-2","event_type":"file_write","risk_level":4,"client_ip":"192.0.2.1","runtime":"` + strings.Repeat("x", 33) + `"}]}`
	assertEnvelope(t, requestV1(s, http.MethodPost, "/api/v1/hips/events/batch", body, "", cert), 400)
	if alerts := rt.center.Alerts(); len(alerts) != 0 {
		t.Fatalf("invalid later batch member caused earlier side effect: %+v", alerts)
	}
}

func TestV1TimeseriesUsesExplicitRetainedWindow(t *testing.T) {
	s, rt := newV1Test(t)
	lg, err := audit.New(t.TempDir(), 1, 3, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lg.Close() })
	rt.logger = lg
	for i := 0; i < 5; i++ {
		lg.Write(audit.Event{Kind: audit.KindRequest, LatencyAvailable: true, ID: fmt.Sprint(i), Time: time.Unix(1800000000+int64(i), 0), Action: "deny", Latency: int64(i + 1)})
	}
	w := requestV1(s, "GET", "/api/v1/stats/timeseries?window=2&bucket_seconds=60", "", rt.cfg.Admin.APIToken, nil)
	assertEnvelope(t, w, 200)
	var response struct {
		Data struct {
			Series []struct {
				Total int   `json:"total"`
				P95   int64 `json:"latency_p95_ms"`
			} `json:"series"`
			Coverage struct {
				Window  int   `json:"window_events"`
				Limited bool  `json:"window_limited"`
				Total   int64 `json:"lifetime_total"`
			} `json:"coverage"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.Data.Coverage.Window != 2 || !response.Data.Coverage.Limited || response.Data.Coverage.Total != 5 || len(response.Data.Series) != 1 || response.Data.Series[0].P95 != 5 {
		t.Fatalf("dishonest coverage/quantile: %s", w.Body.String())
	}
}

func TestLegacyMutationRejectsCrossSiteBasicRequests(t *testing.T) {
	s, rt := newV1Test(t)
	rt.cfg.Rules.Files = nil // Embedded-only candidate; no missing default fixture.
	t.Cleanup(s.Close)
	for _, tc := range []struct {
		origin, fetch string
		want          int
	}{
		{"https://attacker.test", "", 403}, {"", "cross-site", 403}, {"http://example.com", "", 200}, {"", "", 200},
	} {
		r := httptest.NewRequest("POST", "http://example.com/api/rules/reload", nil)
		r.RemoteAddr = "127.0.0.1:1234"
		r.SetBasicAuth(rt.cfg.Admin.User, rt.cfg.Admin.Password)
		if tc.origin != "" {
			r.Header.Set("Origin", tc.origin)
		}
		if tc.fetch != "" {
			r.Header.Set("Sec-Fetch-Site", tc.fetch)
		}
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Fatalf("origin=%s fetch=%s: %d %s", tc.origin, tc.fetch, w.Code, w.Body.String())
		}
	}
}
