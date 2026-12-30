package site

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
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

func spec2Gateway(t *testing.T, origin string, p fusion.Policy, limit int, rule string) (*Runtime, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "audit")
	logger, err := audit.New(dir, 1, 100, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logger.Close() })
	engine := rules.New(rules.Options{})
	engine.Load(map[string]string{"spec2.conf": rule})
	if errs := engine.Stats().Errors; len(errs) != 0 {
		t.Fatal(errs)
	}
	cfg := &config.Config{Mode: "block", Audit: config.Audit{StoreBody: true}, Rules: config.RuleSet{BodyLimit: limit, Semantic: true}, Sites: []config.Site{{ID: "spec2", Name: "spec2", Domains: []string{"*"}, Upstream: origin, Fusion: &p}}}
	rt := New(cfg, engine, logger)
	t.Cleanup(rt.Close)
	return rt, dir
}

// These bounded synthetic requests verify the gateway inspection contract and
// complete forwarding. They are not a load test or production acceptance data.
func TestSpec2T17GatewayBodyBoundaryAndCompleteForwarding(t *testing.T) {
	const capBytes = 8 << 20
	for _, tc := range []struct {
		name      string
		limit, n  int
		truncated bool
	}{
		{"below_8MiB", capBytes, capBytes - 1, false},
		{"exactly_8MiB", capBytes, capBytes, false},
		// Explicit configuration continues to cap inspection at the selected
		// size, while omitted/zero configuration uses the contractual 8MiB.
		{"above_explicit_8MiB", capBytes, capBytes + 1, true},
		{"default_above_1MiB", 0, (1 << 20) + 1, false},
		{"default_below_8MiB", 0, capBytes - 1, false},
		{"default_exactly_8MiB", 0, capBytes, false},
		{"default_above_8MiB", 0, capBytes + 1, true},
		{"explicit_lower_limit", 1 << 20, (1 << 20) + 1, true},
	} {
		for _, unknownLength := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/unknown_length=%v", tc.name, unknownLength), func(t *testing.T) {
				payload := bytes.Repeat([]byte("b"), tc.n)
				copy(payload[len(payload)-16:], "complete-tail-ok")
				wantHash := sha256.Sum256(payload)
				type observation struct {
					n         int64
					hash      [32]byte
					truncated bool
					err       error
				}
				forwarded := make(chan observation, 1)
				origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
					h := sha256.New()
					n, err := io.Copy(h, req.Body)
					var sum [32]byte
					copy(sum[:], h.Sum(nil))
					forwarded <- observation{n: n, hash: sum, err: err}
					_, _ = io.WriteString(w, "complete")
				}))
				defer origin.Close()
				p := fusion.DefaultPolicy()
				p.EnableSemantic, p.EnableResponseDetect = false, false
				rt, _ := spec2Gateway(t, origin.URL, p, tc.limit, "")
				inspected := make(chan observation, 1)
				if err := rt.Fusion().Register(fusion.ModuleGateway, func(_ context.Context, h fusion.HTTPContext) (fusion.Result, error) {
					inspected <- observation{n: int64(len(h.RawBody)), hash: sha256.Sum256(h.RawBody), truncated: h.BodyTruncated}
					return fusion.Result{Verdict: fusion.Allow}, nil
				}, fusion.ModuleOptions{Timeout: time.Second}); err != nil {
					t.Fatal(err)
				}
				gateway := httptest.NewServer(rt)
				defer gateway.Close()
				var reader io.Reader = bytes.NewReader(payload)
				if unknownLength {
					reader = io.NopCloser(reader)
				}
				req, err := http.NewRequest(http.MethodPost, gateway.URL+"/document", reader)
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Content-Type", "application/octet-stream")
				resp, err := gateway.Client().Do(req)
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if err != nil || resp.StatusCode != 200 || string(body) != "complete" {
					t.Fatalf("gateway status=%d body=%q err=%v", resp.StatusCode, body, err)
				}
				select {
				case got := <-inspected:
					inspectionLimit := tc.limit
					if inspectionLimit <= 0 {
						inspectionLimit = capBytes
					}
					wantN := min(tc.n, inspectionLimit)
					if got.n != int64(wantN) || got.hash != sha256.Sum256(payload[:wantN]) || got.truncated != tc.truncated {
						t.Fatalf("inspection length=%d truncated=%v hash=%x; want length=%d truncated=%v", got.n, got.truncated, got.hash, wantN, tc.truncated)
					}
				default:
					t.Fatal("gateway never delivered the inspection context")
				}
				got := <-forwarded
				if got.err != nil || got.n != int64(tc.n) || got.hash != wantHash {
					t.Fatalf("complete upstream body lost: length=%d hash=%x err=%v", got.n, got.hash, got.err)
				}
				events := rt.Log().Recent(2)
				if len(events) != 1 || strings.Contains(events[0].Msg, "body_truncated") != tc.truncated {
					t.Fatalf("audit truncation marker disagrees: %+v", events)
				}
			})
		}
	}
}

func TestSpec2T18GatewayMasksFixedCandidatesWithoutAuditOriginals(t *testing.T) {
	const original = "synthetic contact 13900000000; synthetic identity 110000200001010000; end"
	const masked = "synthetic contact 139****0000; synthetic identity 110***********0000; end"
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, original)
	}))
	defer origin.Close()
	rt, dir := spec2Gateway(t, origin.URL, fusion.DefaultPolicy(), 1024, "")
	w := httptest.NewRecorder()
	rt.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://test.local/profile", nil))
	if w.Code != 200 || w.Body.String() != masked {
		t.Fatalf("fixed candidate response: status=%d body=%q", w.Code, w.Body.String())
	}
	alerts := rt.Fusion().Alerts()
	if len(alerts) != 1 || len(alerts[0].Evidences) == 0 {
		t.Fatalf("response evidence missing: %+v", alerts)
	}
	// Center may aggregate response categories sharing a source/type and an
	// empty snippet. ScanResponse's separate candidate types are tested directly.
	for _, evidence := range alerts[0].Evidences {
		if evidence.Source != fusion.ModuleResponseScan || evidence.PayloadSnippet != "" {
			t.Fatalf("response scan retained a snippet: %+v", evidence)
		}
	}
	if len(rt.Fusion().Bans()) != 0 {
		t.Fatal("response scan created a request ban")
	}
	checkNoOriginal := func(label string, b []byte) {
		t.Helper()
		for _, candidate := range []string{"13900000000", "110000200001010000"} {
			if bytes.Contains(b, []byte(candidate)) {
				t.Fatalf("%s retained synthetic original %q", label, candidate)
			}
		}
	}
	for label, value := range map[string]any{"fusion alerts": alerts, "audit memory": rt.Log().Recent(10)} {
		b, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		checkNoOriginal(label, b)
	}
	if err := rt.Log().Close(); err != nil { // flush the asynchronous disk sink
		t.Fatal(err)
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	records := 0
	for _, file := range files {
		if file.IsDir() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, file.Name()))
		if err != nil {
			t.Fatal(err)
		}
		checkNoOriginal("audit disk", b)
		for _, line := range bytes.Split(bytes.TrimSpace(b), []byte("\n")) {
			if len(line) == 0 {
				continue
			}
			var event audit.Event
			if err := json.Unmarshal(line, &event); err != nil {
				t.Fatal(err)
			}
			if event.ID == w.Header().Get("X-Trace-ID") && event.Status == 200 {
				records++
			}
		}
	}
	if records != 1 {
		t.Fatalf("expected one flushed request audit record, got %d", records)
	}
}

func TestSpec2T20OrdinaryQuotedBusinessTextDoesNotBlock(t *testing.T) {
	const text = "O'Reilly -- book order; customer's note: 'gift wrap please'"
	for _, whitelisted := range []bool{false, true} {
		for _, contentType := range []string{"text/plain", "application/json", "application/x-www-form-urlencoded"} {
			t.Run(fmt.Sprintf("whitelist=%v/%s", whitelisted, contentType), func(t *testing.T) {
				origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
					_, _ = io.Copy(w, req.Body)
				}))
				defer origin.Close()
				p := fusion.DefaultPolicy()
				// The production scheduler caps semantic work at 25ms in high mode;
				// keep this real gateway fixture on that explicit supported budget.
				p.SemanticMode = "high"
				if whitelisted {
					p.SiteWhitelistPath = []string{"/order/note"}
				}
				// A weak punctuation rule exercises real rule + semantic fusion at
				// unchanged defaults; the ordinary prose contains no executable code.
				rule := `SecRule REQUEST_BODY "@contains '" "id:917020,phase:2,pass,log,msg:'quoted business text',setvar:tx.inbound_anomaly_score=+1"`
				rt, _ := spec2Gateway(t, origin.URL, p, 4096, rule)
				body := text
				if contentType == "application/json" {
					b, _ := json.Marshal(map[string]string{"note": text})
					body = string(b)
				} else if contentType == "application/x-www-form-urlencoded" {
					body = url.Values{"note": {text}}.Encode()
				}
				req := httptest.NewRequest(http.MethodPost, "http://test.local/order/note?label="+url.QueryEscape(text), strings.NewReader(body))
				req.Header.Set("Content-Type", contentType)
				w := httptest.NewRecorder()
				rt.ServeHTTP(w, req)
				if w.Code != 200 || w.Body.String() != body {
					t.Fatalf("business request altered/blocked: status=%d body=%q audit=%+v", w.Code, w.Body.String(), rt.Log().Recent(1))
				}
				if len(rt.Fusion().Bans()) != 0 || len(rt.Fusion().Alerts()) != 0 {
					t.Fatalf("ordinary punctuation produced ban/alert: bans=%+v alerts=%+v", rt.Fusion().Bans(), rt.Fusion().Alerts())
				}
				events := rt.Log().Recent(1)
				if len(events) != 1 || strings.Contains(events[0].Msg, "semantic_timeout") {
					t.Fatalf("missing audit or semantic path timed out: %+v", events)
				}
				if !whitelisted && contentType != "application/x-www-form-urlencoded" && events[0].Findings == 0 {
					t.Fatal("weak punctuation rule fixture did not exercise fusion")
				}
			})
		}
	}
}
