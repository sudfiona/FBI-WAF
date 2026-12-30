package site

import (
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
	"fbiwaf/internal/fusion"
	"fbiwaf/internal/rules"
)

// Synthetic pattern candidates only: these tests make no identity-validity or
// PII-classification accuracy claim. Keep failures free of response contents.
var responseAuditCandidates = []string{"13900000000", "11000020000101000X", "11000020000101000x"}

type responseAuditObservation struct {
	body      []byte
	header    http.Header
	trace     string
	observe   string
	recent    []audit.Event
	disk      []audit.Event
	diskBytes []byte
	alerts    []fusion.Alert
	banCount  int
}

func responseAuditExchange(t *testing.T, mode string, observeOnly, storeBody bool, body []byte, encoding string) responseAuditObservation {
	t.Helper()
	type upstreamRequest struct{ trace, observe string }
	upstream := make(chan upstreamRequest, 1)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		upstream <- upstreamRequest{req.Header.Get("X-Trace-ID"), req.Header.Get("X-FBIWAF-Observe-Only")}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Trace-ID", "forged-origin")
		if encoding != "" {
			w.Header().Set("Content-Encoding", encoding)
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(origin.Close)
	dir := t.TempDir()
	logger, err := audit.New(dir, 1, 100, storeBody)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logger.Close() })
	p := fusion.DefaultPolicy()
	p.EnableSemantic = false
	p.AutoBanTTLSec = 0
	p.ObserveOnly = observeOnly
	engine := rules.New(rules.Options{})
	engine.Load(map[string]string{})
	rt := New(&config.Config{
		Mode: config.Mode(mode), Audit: config.Audit{StoreBody: storeBody},
		Sites: []config.Site{{ID: "response-audit", Name: "response-audit", Domains: []string{"*"}, Upstream: origin.URL, Fusion: &p}},
	}, engine, logger)
	t.Cleanup(rt.Close)
	gateway := httptest.NewServer(rt)
	t.Cleanup(gateway.Close)
	client := gateway.Client()
	client.Timeout = 5 * time.Second
	req, err := http.NewRequest(http.MethodGet, gateway.URL+"/response-audit", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Trace-ID", "forged-client")
	// An explicit Accept-Encoding prevents Go's transports from transparently
	// decompressing the skip fixture before the gateway can observe its encoding.
	acceptEncoding := "identity"
	if encoding != "" {
		acceptEncoding = encoding
	}
	req.Header.Set("Accept-Encoding", acceptEncoding)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	gotBody, readErr := io.ReadAll(resp.Body)
	closeErr := resp.Body.Close()
	if readErr != nil || closeErr != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("response failed: status=%d read_error=%v close_error=%v", resp.StatusCode, readErr, closeErr)
	}
	// Close waits for handlers, including finish(), before Close drains the real
	// asynchronous audit writer. No sleep or disk-write polling is needed.
	gateway.Close()
	if err := logger.Close(); err != nil {
		t.Fatal(err)
	}
	seen := <-upstream
	out := responseAuditObservation{
		body: gotBody, header: resp.Header, trace: seen.trace, observe: seen.observe,
		recent: logger.Recent(10), alerts: rt.Fusion().Alerts(), banCount: len(rt.Fusion().Bans()),
	}
	files, err := filepath.Glob(filepath.Join(dir, "audit-*.log"))
	if err != nil || len(files) != 1 {
		t.Fatalf("audit file count=%d error=%v", len(files), err)
	}
	out.diskBytes, err = os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(bytes.NewReader(out.diskBytes))
	for {
		var ev audit.Event
		err := decoder.Decode(&ev)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal("audit file is not valid JSON events")
		}
		out.disk = append(out.disk, ev)
	}
	return out
}

func assertResponseAuditPrivate(t *testing.T, got responseAuditObservation) {
	t.Helper()
	trace := got.header.Get("X-Trace-ID")
	decodedTrace, err := hex.DecodeString(strings.ReplaceAll(trace, "-", ""))
	if err != nil || len(decodedTrace) != 16 || len(trace) != 36 || trace != got.trace || trace == "forged-client" || trace == "forged-origin" {
		t.Fatal("gateway/upstream trace is missing, malformed, or inconsistent")
	}
	for _, events := range [][]audit.Event{got.recent, got.disk} {
		if len(events) != 1 {
			t.Fatalf("audit event count=%d want=1", len(events))
		}
		ev := events[0]
		if ev.ID != trace || ev.Kind != audit.KindRequest || ev.Site != "response-audit" || ev.Status != 200 || ev.Action != "pass" {
			t.Fatal("audit event lost request identity/status")
		}
		if ev.ResBody != "" {
			t.Fatal("response body was retained in audit")
		}
	}
	for _, alert := range got.alerts {
		if alert.TraceID != trace || alert.SiteID != "response-audit" || alert.ID == "" {
			t.Fatal("response alert lost usable request correlation")
		}
	}
	for _, value := range []any{got.recent, got.disk, got.alerts} {
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		for _, candidate := range responseAuditCandidates {
			if bytes.Contains(encoded, []byte(candidate)) || bytes.Contains(got.diskBytes, []byte(candidate)) {
				t.Fatal("original response candidate leaked to audit, evidence, or diagnostics")
			}
		}
	}
	if got.banCount != 0 {
		t.Fatal("response observation created a ban")
	}
}

func TestGatewayResponseAuditPrivacyAndModes(t *testing.T) {
	// Cross the evidence budget and end in both identity variants so retaining a
	// bounded evidence set cannot accidentally stop masking the response tail.
	body := []byte(strings.Repeat(responseAuditCandidates[0]+" ", 130) + responseAuditCandidates[1] + " " + responseAuditCandidates[2])
	masked := bytes.ReplaceAll(body, []byte(responseAuditCandidates[0]), []byte("139****0000"))
	masked = bytes.ReplaceAll(masked, []byte(responseAuditCandidates[1]), []byte("110***********000X"))
	masked = bytes.ReplaceAll(masked, []byte(responseAuditCandidates[2]), []byte("110***********000x"))
	for _, tc := range []struct {
		name, mode string
		observe    bool
		mask       bool
	}{
		{"block", "block", false, true},
		{"monitor", "monitor", false, false},
		{"observe_only", "block", true, false},
	} {
		for _, storeBody := range []bool{false, true} {
			name := tc.name + "/store_body_off"
			if storeBody {
				name = tc.name + "/store_body_on"
			}
			t.Run(name, func(t *testing.T) {
				got := responseAuditExchange(t, tc.mode, tc.observe, storeBody, body, "")
				assertResponseAuditPrivate(t, got)
				want := body
				if tc.mask {
					want = masked
				}
				if !bytes.Equal(got.body, want) {
					t.Fatal("response body differs from mode's expected full masking/pass-through")
				}
				if (got.observe == "true") != !tc.mask {
					t.Fatal("upstream observation header disagrees with effective mode")
				}
				if len(got.alerts) != 1 || len(got.alerts[0].Evidences) == 0 {
					t.Fatal("response detection did not reach fusion alert evidence")
				}
				alert := got.alerts[0]
				if alert.Verdict != fusion.Allow || alert.Score != 0 || len(alert.Diagnostics) != 0 {
					t.Fatal("response observation changed verdict/score or emitted unexpected diagnostics")
				}
				for _, ev := range alert.Evidences {
					if ev.Source != fusion.ModuleResponseScan || ev.AttackType != "sensitive_leak" || ev.PayloadSnippet != "" || ev.Confidence != .8 {
						t.Fatal("response evidence lost safe detector metadata")
					}
				}
				// RecordResponse deduplicates same-type evidence. The retained first
				// evidence must still carry the scanner's safe truncation summary.
				extra := alert.Evidences[0].Extra
				if extra["diagnostic"] != "response_evidence_truncated" || extra["candidate_count"] != "132" || extra["omitted_evidence_count"] != "4" {
					t.Fatal("fusion aggregation dropped bounded evidence diagnostics")
				}
			})
		}
	}
}

func TestGatewayResponseAuditOversizeSkipPrivacy(t *testing.T) {
	// The gateway's >4 MiB fail-open contract forwards ALL original bytes. This
	// verifies safe diagnostics, not a claim that oversized bodies are masked.
	body := append([]byte(responseAuditCandidates[0]+" "), bytes.Repeat([]byte("."), 4<<20)...)
	body = append(body, []byte(" "+responseAuditCandidates[1])...)
	got := responseAuditExchange(t, "block", false, true, body, "")
	assertResponseAuditPrivate(t, got)
	if !bytes.Equal(got.body, body) {
		t.Fatal("oversize fail-open response was truncated or rewritten")
	}
	if len(got.alerts) != 1 || len(got.alerts[0].Evidences) != 0 || strings.Join(got.alerts[0].Diagnostics, ";") != "response_body_limit_fail_open" {
		t.Fatal("oversize response diagnostic/evidence contract changed")
	}
	if got.recent[0].Msg != " [response_body_limit_fail_open]" || got.disk[0].Msg != got.recent[0].Msg {
		t.Fatal("oversize diagnostic did not reach ring and disk audit")
	}
}

func TestGatewayResponseAuditCandidateTypes(t *testing.T) {
	for _, tc := range []struct {
		name, candidate, masked, reason string
	}{
		{"phone", responseAuditCandidates[0], "139****0000", "phone candidate detected"},
		{"identity_upper_x", responseAuditCandidates[1], "110***********000X", "identity_number candidate detected"},
		{"identity_lower_x", responseAuditCandidates[2], "110***********000x", "identity_number candidate detected"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := responseAuditExchange(t, "block", false, true, []byte("candidate "+tc.candidate), "")
			assertResponseAuditPrivate(t, got)
			if string(got.body) != "candidate "+tc.masked {
				t.Fatal("single candidate was not masked")
			}
			if len(got.alerts) != 1 || len(got.alerts[0].Evidences) != 1 {
				t.Fatal("single candidate lost response evidence")
			}
			ev := got.alerts[0].Evidences[0]
			if ev.Source != fusion.ModuleResponseScan || ev.AttackType != "sensitive_leak" || ev.Reason != tc.reason || ev.PayloadSnippet != "" || len(ev.Extra) != 0 {
				t.Fatal("single candidate evidence lost safe type classification")
			}
		})
	}
}

func TestGatewayResponseAuditAtInspectionLimit(t *testing.T) {
	const limit = 4 << 20
	prefix := []byte(responseAuditCandidates[0] + " ")
	suffix := []byte(" " + responseAuditCandidates[1])
	body := append(prefix, bytes.Repeat([]byte("."), limit-len(prefix)-len(suffix))...)
	body = append(body, suffix...)
	got := responseAuditExchange(t, "block", false, true, body, "")
	assertResponseAuditPrivate(t, got)
	want := bytes.ReplaceAll(body, []byte(responseAuditCandidates[0]), []byte("139****0000"))
	want = bytes.ReplaceAll(want, []byte(responseAuditCandidates[1]), []byte("110***********000X"))
	if len(got.body) != limit || !bytes.Equal(got.body, want) {
		t.Fatal("exact-limit response lost full-body masking")
	}
	if len(got.alerts) != 1 || len(got.alerts[0].Evidences) == 0 || len(got.alerts[0].Diagnostics) != 0 || got.recent[0].Msg != "" {
		t.Fatal("exact-limit response incorrectly took scan-skip path")
	}
}

func TestGatewayResponseAuditCompressedSkipPrivacy(t *testing.T) {
	plain := []byte(strings.Join(responseAuditCandidates, " "))
	var compressed bytes.Buffer
	zw := gzip.NewWriter(&compressed)
	if _, err := zw.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	got := responseAuditExchange(t, "block", false, true, compressed.Bytes(), "gzip")
	assertResponseAuditPrivate(t, got)
	if got.header.Get("Content-Encoding") != "gzip" || !bytes.Equal(got.body, compressed.Bytes()) {
		t.Fatal("compressed skip response changed encoded representation")
	}
	if len(got.alerts) != 0 {
		t.Fatal("compressed skip fabricated response evidence")
	}
	if got.recent[0].Msg != " [compressed_response_scan_skipped]" || got.disk[0].Msg != got.recent[0].Msg {
		t.Fatal("compressed skip diagnostic did not reach ring and disk audit")
	}
}
