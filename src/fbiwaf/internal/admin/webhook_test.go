package admin

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"fbiwaf/internal/config"
	"fbiwaf/internal/fusion"
)

func TestPublicWebhookIPBlocksPrivateAndReserved(t *testing.T) {
	for _, ip := range []string{
		"127.0.0.1", "10.2.3.4", "172.16.0.1", "169.254.169.254", "192.168.1.2",
		"100.64.0.1", "100.127.255.254", "0.1.2.3", "224.0.0.1", "240.0.0.1",
		"192.0.0.1", "192.0.2.1", "198.18.0.1", "198.51.100.1", "203.0.113.1",
		"::", "::1", "::ffff:127.0.0.1", "::ffff:10.2.3.4", "fc00::1", "fe80::1",
		"ff02::1", "2001:db8::1", "2001:10::1",
	} {
		t.Run(ip, func(t *testing.T) {
			if publicWebhookIP(net.ParseIP(ip)) {
				t.Errorf("accepted non-public IP %s", ip)
			}
		})
	}
	for _, ip := range []string{"1.1.1.1", "8.8.8.8", "::ffff:1.1.1.1", "2606:4700:4700::1111"} {
		if !publicWebhookIP(net.ParseIP(ip)) {
			t.Errorf("rejected public IP %s", ip)
		}
	}
	if publicWebhookIP(nil) {
		t.Fatal("accepted invalid IP")
	}
}

func TestWebhookSignatureIsTimestampAndBodyHMAC(t *testing.T) {
	body := []byte(`{"id":"a"}`)
	ts := "1730000000"
	secret := "01234567890123456789012345678901"
	// Fixed HMAC-SHA256 fixture calculated independently with .NET HMACSHA256.
	want := "sha256=b236f7b3a73d3ee2d5ff7106dd06aeb5b15a029b729d3ee1b786b0a9ccb21efa"
	if got := webhookRequestSignature(ts, body, secret); got != want {
		t.Fatalf("signature=%s want=%s", got, want)
	}
	for name, got := range map[string]string{
		"timestamp": webhookRequestSignature("1730000001", body, secret),
		"body":      webhookRequestSignature(ts, []byte(`{"id":"b"}`), secret),
		"secret":    webhookRequestSignature(ts, body, secret+"x"),
	} {
		if got == want {
			t.Errorf("changing %s did not change signature", name)
		}
	}
}

func TestWebhookTransportUsesResolvedAddressAndNoProxy(t *testing.T) {
	requests := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- r.Host
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	// The unresolvable hostname must never reach DNS or this bogus proxy.
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("NO_PROXY", "")
	_, port, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://hooks.invalid:"+port+"/alerts", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	tr := webhookTransport{ips: []net.IP{net.ParseIP("127.0.0.1")}, host: "hooks.invalid"}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatalf("pinned local delivery failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("status=%d", resp.StatusCode)
	}
	if host := <-requests; host != "hooks.invalid:"+port {
		t.Fatalf("original HTTP Host lost: %s", host)
	}
	req.URL.Host = "other.invalid:" + port
	if resp, err := tr.RoundTrip(req); err == nil {
		resp.Body.Close()
		t.Fatal("transport accepted host different from validated destination")
	}
	select {
	case <-requests:
		t.Fatal("changed destination reached server")
	default:
	}
}

type webhookRoundTripFunc func(*http.Request) (*http.Response, error)

func (f webhookRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func newWebhookTestDispatcher(t *testing.T) *webhookDispatcher {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	generation, generationCancel := context.WithCancel(ctx)
	d := &webhookDispatcher{ctx: ctx, cancel: cancel, generation: generation, generationCancel: generationCancel, capacity: 1, failedCapacity: 100000, wake: make(chan struct{}, 1), seen: map[string]webhookSeen{}, spoolPath: filepath.Join(t.TempDir(), "failed.json")}
	t.Cleanup(d.Close)
	return d
}

func TestWebhookPostSignsRequestAndRejectsRedirects(t *testing.T) {
	for _, status := range []int{http.StatusAccepted, http.StatusFound, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var calls atomic.Int32
			type receivedRequest struct {
				body   []byte
				header http.Header
			}
			received := make(chan receivedRequest, 2)
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				body, _ := io.ReadAll(r.Body)
				received <- receivedRequest{body: body, header: r.Header.Clone()}
				if r.Method != http.MethodPost || r.URL.Path != "/alerts" || r.Host != "hooks.invalid" {
					t.Errorf("unexpected request: %s %s host=%s", r.Method, r.URL, r.Host)
				}
				w.Header().Set("Location", "/redirected")
				w.WriteHeader(status)
			}))
			defer server.Close()
			target, _ := url.Parse(server.URL)
			d := newWebhookTestDispatcher(t)
			lookups := 0
			d.lookupIPAddr = func(ctx context.Context, host string) ([]net.IPAddr, error) {
				lookups++
				if host != "hooks.invalid" {
					t.Errorf("lookup host=%s", host)
				}
				return []net.IPAddr{{IP: net.ParseIP("1.1.1.1")}}, nil
			}
			// DNS policy remains active; only the final HTTP exchange is routed to TLS httptest.
			d.transport = webhookRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				local := r.Clone(r.Context())
				local.URL.Scheme, local.URL.Host = target.Scheme, target.Host
				local.Host = r.URL.Host
				return server.Client().Transport.RoundTrip(local)
			})
			cfg := config.Webhook{URL: "https://hooks.invalid/alerts", Secret: strings.Repeat("s", 32)}
			body := []byte(`{"id":"alert-1"}`)
			err := d.post(cfg, body)
			if status == http.StatusAccepted && err != nil {
				t.Fatal(err)
			}
			if status != http.StatusAccepted && (err == nil || !strings.Contains(err.Error(), "HTTP")) {
				t.Fatalf("expected HTTP status failure, got %v", err)
			}
			if calls.Load() != 1 || lookups != 1 {
				t.Fatalf("requests=%d lookups=%d; redirects must not be followed", calls.Load(), lookups)
			}
			got := <-received
			if string(got.body) != string(body) || got.header.Get("Content-Type") != "application/json" {
				t.Fatalf("body=%q headers=%v", got.body, got.header)
			}
			ts := got.header.Get("X-FBIWAF-Timestamp")
			if n, err := strconv.ParseInt(ts, 10, 64); err != nil || n <= 0 {
				t.Fatalf("invalid timestamp header %q", ts)
			}
			if got.header.Get("X-FBIWAF-Signature") != webhookRequestSignature(ts, body, cfg.Secret) {
				t.Fatal("request signature does not authenticate timestamp and delivered body")
			}
		})
	}
}

func TestWebhookPostRejectsNonPublicDNSBeforeTransport(t *testing.T) {
	for name, addresses := range map[string][]net.IPAddr{
		"loopback": {{IP: net.ParseIP("127.0.0.1")}},
		"private":  {{IP: net.ParseIP("10.0.0.1")}},
		"mixed":    {{IP: net.ParseIP("1.1.1.1")}, {IP: net.ParseIP("::1")}},
		"reserved": {{IP: net.ParseIP("2001:db8::1")}},
	} {
		t.Run(name, func(t *testing.T) {
			d := newWebhookTestDispatcher(t)
			d.lookupIPAddr = func(context.Context, string) ([]net.IPAddr, error) { return addresses, nil }
			d.transport = webhookRoundTripFunc(func(*http.Request) (*http.Response, error) {
				t.Error("non-public destination reached transport")
				return nil, errors.New("unexpected transport call")
			})
			err := d.post(config.Webhook{URL: "https://hooks.invalid", Secret: strings.Repeat("s", 32)}, nil)
			if err == nil || !strings.Contains(err.Error(), "non-public IP") {
				t.Fatalf("expected DNS policy rejection, got %v", err)
			}
		})
	}
}

func TestWebhookEndpointChangeCancelsInflightAndRejectsOldEndpoint(t *testing.T) {
	d := newWebhookTestDispatcher(t)
	cfg := config.Webhook{URL: "https://old.invalid", Secret: strings.Repeat("s", 32)}
	d.updateEndpoint(cfg.URL)
	oldGeneration := d.generation
	d.updateEndpoint(cfg.URL)
	if d.generation != oldGeneration || oldGeneration.Err() != nil {
		t.Fatal("unchanged endpoint canceled current generation")
	}
	d.lookupIPAddr = func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("1.1.1.1")}}, nil
	}
	started := make(chan struct{})
	d.transport = webhookRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		close(started)
		<-r.Context().Done()
		return nil, r.Context().Err()
	})
	finished := make(chan error, 1)
	go func() { finished <- d.post(cfg, []byte("{}")) }()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("request did not start")
	}
	d.updateEndpoint("https://new.invalid")
	select {
	case err := <-finished:
		if err == nil || oldGeneration.Err() != context.Canceled {
			t.Fatalf("in-flight request was not canceled: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("endpoint change did not cancel in-flight request")
	}
	if err := d.post(cfg, nil); err == nil || !strings.Contains(err.Error(), "endpoint changed") {
		t.Fatalf("old endpoint accepted: %v", err)
	}
}

func TestWebhookQueueDropsOverflowAndDetachesAlert(t *testing.T) {
	d := newWebhookTestDispatcher(t)
	s, rt := newV1Test(t)
	s.Close()
	s.webhook = d
	d.s = s
	cfg := rt.Config()
	cfg.Webhook = config.Webhook{Enabled: true, URL: "https://hooks.invalid", Secret: strings.Repeat("s", 32), QueueCapacity: 1}
	rt.Reload(cfg)
	a := fusion.Alert{ID: "first", FinalVerdict: fusion.FinalVerdict{Evidences: []fusion.Evidence{{AttackType: "sqli", Reason: "original"}}}}
	s.NotifyAlert(a)
	a.Evidences[0].Reason = "mutated"
	s.NotifyAlert(fusion.Alert{ID: "overflow"})
	if len(d.queue) != 1 || d.stats().Dropped != 1 {
		t.Fatalf("queue=%d dropped=%d", len(d.queue), d.stats().Dropped)
	}
	p := d.queue[0]
	if p.ID != "first" || len(p.Evidence) != 1 || p.Evidence[0].Reason != "original" {
		t.Fatalf("queued alert was replaced or aliased: %+v", p)
	}
	d.flushQueue()
	if len(d.queue) != 0 {
		t.Fatal("queue was not flushed")
	}
}

func TestWebhookCloseIdempotentCancelsWorkers(t *testing.T) {
	d := newWebhookTestDispatcher(t)
	d.wg.Add(1)
	exited := make(chan struct{})
	go func() { defer d.wg.Done(); <-d.done(); close(exited) }()
	d.Close()
	d.Close()
	select {
	case <-exited:
	case <-time.After(time.Second):
		t.Fatal("worker did not exit")
	}
	if d.generation.Err() != context.Canceled {
		t.Fatal("close did not cancel in-flight generation")
	}
}

func TestWebhookHandlerAuthSecretRedactionAndPatchPersistence(t *testing.T) {
	s, rt := newV1Test(t)
	defer s.Close()
	token := rt.Config().Admin.APIToken
	secret := "webhook-secret-that-must-never-leak"
	body := `{"enabled":true,"url":"https://hooks.invalid/alerts","secret":"` + secret + `","queue_capacity":4}`
	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodPatch} {
		assertEnvelope(t, requestV1(s, method, "/api/v1/webhook", body, "", nil), http.StatusUnauthorized)
	}
	if rt.Config().Webhook.Secret != "" {
		t.Fatal("unauthenticated request changed webhook configuration")
	}
	w := requestV1(s, http.MethodPut, "/api/v1/webhook", body, token, nil)
	assertEnvelope(t, w, http.StatusOK)
	if strings.Contains(w.Body.String(), secret) {
		t.Fatal("save response disclosed secret")
	}
	w = requestV1(s, http.MethodGet, "/api/v1/webhook", "", token, nil)
	assertEnvelope(t, w, http.StatusOK)
	var response struct {
		Data struct {
			Config           config.Webhook `json:"config"`
			SecretConfigured bool           `json:"secret_configured"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(w.Body.String(), secret) || response.Data.Config.Secret != "" || !response.Data.SecretConfigured {
		t.Fatalf("GET secret redaction failed: %s", w.Body.String())
	}
	for _, patchSecret := range []string{"", RedactedPassword} {
		patch := `{"secret":"` + patchSecret + `","timeout_sec":7}`
		w = requestV1(s, http.MethodPatch, "/api/v1/webhook", patch, token, nil)
		assertEnvelope(t, w, http.StatusOK)
		if strings.Contains(w.Body.String(), secret) {
			t.Fatal("PATCH response disclosed secret")
		}
		disk, err := config.Load(s.path)
		if err != nil {
			t.Fatal(err)
		}
		if disk.Webhook.Secret != secret || rt.Config().Webhook.Secret != secret || disk.Webhook.TimeoutSec != 7 {
			t.Fatal("PATCH did not preserve secret and persist updated timeout")
		}
	}
	before := rt.Config().Webhook
	for _, patch := range []string{
		`{"url":"http://hooks.invalid"}`, `{"url":"https://user:pass@hooks.invalid"}`,
		`{"url":"https://hooks.invalid/#fragment"}`, `{"url":"https://"}`,
		`{"secret":"short"}`, `{"queue_capacity":10001}`, `{"timeout_sec":61}`, `{"max_retries":11}`,
	} {
		assertEnvelope(t, requestV1(s, http.MethodPatch, "/api/v1/webhook", patch, token, nil), http.StatusBadRequest)
		if !reflect.DeepEqual(rt.Config().Webhook, before) {
			t.Fatalf("rejected PATCH mutated active config: %s", patch)
		}
	}
	disk, err := config.Load(s.path)
	if err != nil || !reflect.DeepEqual(disk.Webhook, before) {
		t.Fatalf("rejected PATCH mutated persisted config: %v", err)
	}
}

func webhookTestRuntime(t *testing.T) (*webhookDispatcher, Runtime) {
	t.Helper()
	s, rt := newV1Test(t)
	s.Close()
	d := newWebhookTestDispatcher(t)
	d.s, s.webhook = s, d
	c := rt.Config()
	c.Webhook = config.Webhook{Enabled: true, URL: "https://hooks.invalid/events", Secret: strings.Repeat("s", 32), QueueCapacity: 8, MaxRetries: 3, FailedQueueCapacity: 2}
	rt.Reload(c)
	d.refresh(c.Webhook)
	d.lookupIPAddr = func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("1.1.1.1")}}, nil
	}
	return d, rt
}

func TestWebhookSpecSchemaAndCredentialRedaction(t *testing.T) {
	now := time.Unix(1766000000, 0)
	a := fusion.Alert{ID: "evt-1", ClientIP: "203.0.113.7", CreatedAt: now, FinalVerdict: fusion.FinalVerdict{TraceID: "tr-1", SiteID: "s1", Verdict: fusion.Block, RiskLevel: fusion.RiskHigh, BlockReason: "composite score", BlockTTLSec: 300, Evidences: []fusion.Evidence{{Source: fusion.ModuleSemanticEngine, AttackType: "SQLI", Confidence: 0.93, PayloadSnippet: "id=1' or '1'='1&password=do-not-send", Reason: "semantic"}}}}
	p := webhookFromAlert(a)
	p.Domain = "www.example.com"
	p.Request = webhookRequest{"POST", "/api/login"}
	body, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err = json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"event_id", "trace_id", "site_id", "domain", "verdict", "risk_level", "attack_type", "client_ip", "request", "evidences", "block_reason", "block_ttl_sec", "occurred_at"} {
		if _, ok := got[key]; !ok {
			t.Errorf("missing %s: %s", key, body)
		}
	}
	if len(got) != 13 || got["risk_level"] != "HIGH" || got["occurred_at"] != float64(now.Unix()) {
		t.Fatalf("unexpected schema: %s", body)
	}
	e := got["evidences"].([]any)[0].(map[string]any)
	if e["source"] != "SEMANTIC_ENGINE" || strings.Contains(string(body), "do-not-send") || !strings.Contains(e["snippet"].(string), "id=1'") {
		t.Fatalf("evidence mapping/redaction: %s", body)
	}
}

func TestWebhookRetrySchedulePersistsAndRecovers(t *testing.T) {
	d, _ := webhookTestRuntime(t)
	now := time.Unix(1766000000, 0)
	d.now = func() time.Time { return now }
	var delays []time.Duration
	d.wait = func(ctx context.Context, delay time.Duration) bool {
		delays = append(delays, delay)
		now = now.Add(delay)
		return true
	}
	var calls int
	d.transport = webhookRoundTripFunc(func(*http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 503, Body: io.NopCloser(strings.NewReader("no"))}, nil
	})
	d.send(webhookPayload{ID: "failed", Verdict: "BLOCK"})
	if calls != 4 || !reflect.DeepEqual(delays, []time.Duration{time.Second, 5 * time.Second, 30 * time.Second}) {
		t.Fatalf("calls=%d delays=%v", calls, delays)
	}
	if st := d.stats(); st.Delivered != 0 || st.Failed != 1 || st.FailedBacklog != 1 || st.Retries != 3 {
		t.Fatalf("stats=%+v", st)
	}
	recovered := newWebhookTestDispatcher(t)
	recovered.spoolPath = d.spoolPath
	recovered.loadFailed()
	if len(recovered.failedQueue) != 1 || recovered.failedQueue[0].Payload.ID != "failed" {
		t.Fatal("failed notification not durably recovered")
	}
	now = now.Add(time.Minute)
	d.transport = webhookRoundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 202, Body: io.NopCloser(strings.NewReader("ack"))}, nil
	})
	d.retryFailed()
	if st := d.stats(); st.FailedBacklog != 0 || st.Delivered != 1 {
		t.Fatalf("real ACK not recorded: %+v", st)
	}
	recovered.failedQueue = nil
	recovered.loadFailed()
	if len(recovered.failedQueue) != 0 {
		t.Fatal("ACKed record remained on disk")
	}
}

func TestWebhookDedupFilterEscalationAndLiveCapacity(t *testing.T) {
	d, rt := webhookTestRuntime(t)
	now := time.Unix(1766000000, 0)
	d.now = func() time.Time { return now }
	a := fusion.Alert{ID: "a", ClientIP: "1.2.3.4", CreatedAt: now, UpdatedAt: now, FinalVerdict: fusion.FinalVerdict{SiteID: "s1", Verdict: fusion.Block, RiskLevel: fusion.RiskHigh}}
	d.enqueueAlert(a)
	now = now.Add(time.Minute)
	a.UpdatedAt = now
	a.Count = 200
	d.enqueueAlert(a)
	if len(d.queue) != 1 {
		t.Fatal("repeat UpdatedAt created notification storm")
	}
	a.RiskLevel = fusion.RiskCritical
	d.enqueueAlert(a)
	a.ID = "independent"
	d.enqueueAlert(a)
	if len(d.queue) != 3 {
		t.Fatal("risk escalation or independent alert suppressed")
	}
	c := rt.Config()
	c.Webhook.QueueCapacity = 1
	c.Webhook.EventTypes = []string{"OBSERVE"}
	rt.Reload(c)
	d.refresh(c.Webhook)
	if st := d.stats(); st.Pending != 1 || st.QueueCapacity != 1 || st.Dropped != 2 {
		t.Fatalf("live resize not applied: %+v", st)
	}
	a.ID = "filtered"
	d.enqueueAlert(a)
	if len(d.queue) != 1 {
		t.Fatal("filtered verdict entered queue")
	}
	d.flushQueue()
	a.Verdict = fusion.Observe
	d.enqueueAlert(a)
	if len(d.queue) != 1 {
		t.Fatal("subscribed verdict not queued")
	}
}

func TestWebhookFailedQueueDropsOldestAndPersistsResize(t *testing.T) {
	d, rt := webhookTestRuntime(t)
	for _, id := range []string{"oldest", "middle", "newest"} {
		d.storeFailed(webhookPayload{ID: id}, "https://hooks.invalid/events")
	}
	if st := d.stats(); st.FailedBacklog != 2 || st.Dropped != 1 || st.QueueWarning == "" {
		t.Fatalf("overflow not observable: %+v", st)
	}
	if d.failedQueue[0].Payload.ID != "middle" {
		t.Fatal("failed queue did not evict oldest")
	}
	c := rt.Config()
	c.Webhook.FailedQueueCapacity = 1
	rt.Reload(c)
	d.refresh(c.Webhook)
	recovered := newWebhookTestDispatcher(t)
	recovered.spoolPath = d.spoolPath
	recovered.loadFailed()
	if len(recovered.failedQueue) != 1 || recovered.failedQueue[0].Payload.ID != "newest" {
		t.Fatal("failed queue resize not durable")
	}
}

func TestWebhookEmptyDNSRejectedBeforeTransport(t *testing.T) {
	d := newWebhookTestDispatcher(t)
	d.lookupIPAddr = func(context.Context, string) ([]net.IPAddr, error) { return nil, nil }
	d.transport = webhookRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("empty DNS reached transport"); return nil, nil })
	err := d.post(config.Webhook{URL: "https://hooks.invalid", Secret: strings.Repeat("s", 32)}, nil)
	if err == nil || !strings.Contains(err.Error(), "no addresses") {
		t.Fatalf("empty DNS: %v", err)
	}
}

func TestWebhookRetriesDisabledIsExplicitAndPersisted(t *testing.T) {
	d, rt := webhookTestRuntime(t)
	c := rt.Config()
	c.Webhook.MaxRetries = 0
	rt.Reload(c)
	var calls int
	d.transport = webhookRoundTripFunc(func(*http.Request) (*http.Response, error) { calls++; return nil, errors.New("offline") })
	d.wait = func(context.Context, time.Duration) bool { t.Fatal("zero max_retries waited"); return false }
	d.send(webhookPayload{ID: "no-retry", Verdict: "BLOCK"})
	if calls != 1 || d.stats().Retries != 0 || d.stats().FailedBacklog != 1 {
		t.Fatalf("zero retry semantics calls=%d stats=%+v", calls, d.stats())
	}
	body, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := config.Decode(body)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.Webhook.MaxRetries != 0 || config.Default().Webhook.MaxRetries != 3 {
		t.Fatal("explicit zero not preserved or default not3")
	}
}

func TestWebhookFailedPersistenceErrorIsObservable(t *testing.T) {
	d, _ := webhookTestRuntime(t)
	d.spoolPath = filepath.Join(t.TempDir(), "missing", "queue.json")
	d.storeFailed(webhookPayload{ID: "offline"}, "https://hooks.invalid/events")
	if st := d.stats(); st.FailedBacklog != 1 || st.FailedQueueDurable || st.QueueWarning == "" || !strings.Contains(st.LastError, "persistence failed") {
		t.Fatalf("failed persistence hidden: %+v", st)
	}
}

func TestWebhookFailedRecoveryBoundAndMalformedQueue(t *testing.T) {
	d := newWebhookTestDispatcher(t)
	d.failedCapacity = 2
	records := []webhookFailed{{Payload: webhookPayload{ID: "old"}}, {Payload: webhookPayload{ID: "mid"}}, {Payload: webhookPayload{ID: "new"}}}
	body, _ := json.Marshal(records)
	if err := os.WriteFile(d.spoolPath, body, 0600); err != nil {
		t.Fatal(err)
	}
	d.loadFailed()
	if len(d.failedQueue) != 2 || d.failedQueue[0].Payload.ID != "mid" || d.stats().Dropped != 1 {
		t.Fatal("recovery exceeded bound or failed to discard oldest")
	}
	if err := os.WriteFile(d.spoolPath, []byte("[broken"), 0600); err != nil {
		t.Fatal(err)
	}
	d.failedQueue = nil
	d.loadFailed()
	if len(d.failedQueue) != 0 || !strings.Contains(d.stats().LastError, "invalid") {
		t.Fatal("malformed queue not reported")
	}
}

func TestWebhookTLSCertificateValidationRemainsEnabled(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("invalid TLS certificate reached application")
		w.WriteHeader(204)
	}))
	defer server.Close()
	target, _ := url.Parse(server.URL)
	req, _ := http.NewRequest(http.MethodPost, "https://hooks.invalid:"+target.Port(), strings.NewReader("{}"))
	tr := webhookTransport{ips: []net.IP{net.ParseIP("127.0.0.1")}, host: "hooks.invalid"}
	resp, err := tr.RoundTrip(req)
	if err == nil {
		resp.Body.Close()
		t.Fatal("untrusted TLS certificate accepted")
	}
}

func TestWebhookHandlerNewConfigurationRoundtripAndValidation(t *testing.T) {
	s, rt := newV1Test(t)
	defer s.Close()
	token := rt.Config().Admin.APIToken
	body := `{"enabled":true,"url":"https://hooks.invalid/alerts","secret":"01234567890123456789012345678901","event_types":["BLOCK"],"queue_capacity":7,"failed_queue_capacity":9,"max_retries":3}`
	assertEnvelope(t, requestV1(s, "PUT", "/api/v1/webhook", body, token, nil), 200)
	if st := s.webhook.stats(); st.QueueCapacity != 7 || st.FailedQueueCapacity != 9 {
		t.Fatalf("handler did not apply bounds: %+v", st)
	}
	if !reflect.DeepEqual(rt.Config().Webhook.EventTypes, []string{"BLOCK"}) {
		t.Fatal("event filter not saved")
	}
	for _, patch := range []string{`{"event_types":["UNKNOWN"]}`, `{"event_types":["BLOCK","BLOCK"]}`, `{"failed_queue_capacity":100001}`, `{"max_retries":4}`} {
		assertEnvelope(t, requestV1(s, "PATCH", "/api/v1/webhook", patch, token, nil), 400)
	}
}

func TestWebhookRequestCaptureUsesSanitizedAccessor(t *testing.T) {
	d, _ := webhookTestRuntime(t)
	center := d.s.fusionCenter()
	req := fusion.HTTPContext{TraceID: "schema-request", SiteID: "demo", ClientIP: "1.2.3.4", Method: "POST", URI: "/login?token=do-not-send&id=1", RawPath: "/login", Headers: map[string]string{"Host": "www.example.com", "Authorization": "Bearer do-not-send", "Content-Type": "application/json"}, RawBody: []byte(`{"password":"do-not-send"}`)}
	center.Detect(context.Background(), req, []fusion.Result{{Source: fusion.ModuleRuleEngine, Verdict: fusion.Block, RiskLevel: fusion.RiskCritical, Confidence: 1, Evidences: []fusion.Evidence{{AttackType: "SQLI", Confidence: 1}}}})
	alerts := center.Alerts()
	if len(alerts) != 1 {
		t.Fatalf("alerts=%d", len(alerts))
	}
	d.enqueueAlert(alerts[0])
	if len(d.queue) != 1 {
		t.Fatal("alert not enqueued")
	}
	p := d.queue[0]
	body, _ := json.Marshal(p)
	if p.Domain != "www.example.com" || p.Request.Method != "POST" || strings.Contains(string(body), "do-not-send") || !strings.Contains(p.Request.URI, "id=1") {
		t.Fatalf("request projection not sanitized/correct: %s", body)
	}
}

func TestWebhookRepeatedAlertCanRenotifyAfterCooldown(t *testing.T) {
	d, _ := webhookTestRuntime(t)
	now := time.Unix(1766000000, 0)
	d.now = func() time.Time { return now }
	a := fusion.Alert{ID: "same", CreatedAt: now, UpdatedAt: now, ClientIP: "1.2.3.4", FinalVerdict: fusion.FinalVerdict{SiteID: "demo", Verdict: fusion.Block, RiskLevel: fusion.RiskHigh}}
	d.enqueueAlert(a)
	now = now.Add(6 * time.Minute)
	d.enqueueAlert(a)
	if len(d.queue) != 1 {
		t.Fatal("unchanged historic alert renotified merely because time passed")
	}
	a.UpdatedAt = now
	d.enqueueAlert(a)
	if len(d.queue) != 2 {
		t.Fatal("fresh repeated activity after cooldown suppressed")
	}
	a.SiteID = "another"
	d.enqueueAlert(a)
	if len(d.queue) != 3 {
		t.Fatal("another site's independent alert suppressed")
	}
}

func TestWebhookFailedEndpointIsolationAndShutdownRecovery(t *testing.T) {
	d, rt := webhookTestRuntime(t)
	d.storeFailed(webhookPayload{ID: "old", Verdict: "BLOCK"}, "https://old.invalid")
	d.failedQueue[0].NextAttempt = time.Time{}
	var calls int
	d.transport = webhookRoundTripFunc(func(*http.Request) (*http.Response, error) { calls++; return nil, errors.New("should not send") })
	d.retryFailed()
	if calls != 0 || d.stats().FailedBacklog != 1 {
		t.Fatal("old destination forwarded to current endpoint")
	}
	d.enqueueAlert(fusion.Alert{ID: "pending", CreatedAt: time.Now(), FinalVerdict: fusion.FinalVerdict{Verdict: fusion.Block}})
	d.Close()
	recovered := newWebhookTestDispatcher(t)
	recovered.spoolPath = d.spoolPath
	recovered.loadFailed()
	if len(recovered.failedQueue) != 2 || recovered.failedQueue[1].Payload.ID != "pending" || recovered.failedQueue[1].Endpoint != rt.Config().Webhook.URL {
		t.Fatal("shutdown lost pending notification")
	}
}

func TestWebhookACKCheckpointFailureDoesNotResend(t *testing.T) {
	d, _ := webhookTestRuntime(t)
	now := time.Now()
	d.now = func() time.Time { return now }
	d.storeFailed(webhookPayload{ID: "acked", Verdict: "BLOCK"}, d.s.rt.Config().Webhook.URL)
	now = now.Add(2 * time.Minute)
	var calls int
	d.transport = webhookRoundTripFunc(func(*http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 202, Body: io.NopCloser(strings.NewReader(""))}, nil
	})
	path := d.spoolPath
	d.spoolPath = filepath.Join(t.TempDir(), "missing", "failed.json")
	d.retryFailed()
	if len(d.failedQueue) != 1 || !d.failedQueue[0].acked || calls != 1 || d.stats().Delivered != 1 {
		t.Fatalf("ACK checkpoint lost: calls=%d queue=%+v", calls, d.failedQueue)
	}
	d.retryFailed()
	if calls != 1 {
		t.Fatal("ACKed item posted again after checkpoint failed")
	}
	d.spoolPath = path
	d.retryFailed()
	if calls != 1 || len(d.failedQueue) != 0 {
		t.Fatal("checkpoint retry did not retire ACKed record")
	}
	recovered := newWebhookTestDispatcher(t)
	recovered.spoolPath = path
	recovered.loadFailed()
	if len(recovered.failedQueue) != 0 {
		t.Fatal("ACK checkpoint not committed")
	}
}

func TestWebhookRecoveryRejectsOversizedSnapshot(t *testing.T) {
	d := newWebhookTestDispatcher(t)
	f, err := os.Create(d.spoolPath)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.Truncate(webhookSpoolMaxBytes + 1); err != nil {
		f.Close()
		t.Fatal(err)
	}
	f.Close()
	d.loadFailed()
	if len(d.failedQueue) != 0 || !strings.Contains(d.stats().LastError, "byte limit") {
		t.Fatal("oversized snapshot accepted")
	}
}
