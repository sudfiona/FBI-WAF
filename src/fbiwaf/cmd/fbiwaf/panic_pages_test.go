package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/responsepage"
	"fbiwaf/internal/rules"
	"fbiwaf/internal/site"
)

type panicPageRuntime struct{ *site.Runtime }

func (panicPageRuntime) ServeHTTP(http.ResponseWriter, *http.Request) {
	panic("private-runtime-panic")
}

func TestPanicPageUsesRuntimeThemeAndHead(t *testing.T) {
	cfg := validConfig(t)
	cfg.ResponsePages = responsepage.Config{BrandName: "Global Operations", ErrorTitle: "Global outage"}
	cfg.Sites[0].ResponsePages = &responsepage.Config{BrandName: "Custom Operations", ErrorTitle: "Site outage"}
	runtime := site.New(cfg, rules.New(rules.Options{}), nil)
	defer runtime.Close()
	h := recoverTo500(panicPageRuntime{runtime}, nil)
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		t.Run(method, func(t *testing.T) {
			req := httptest.NewRequest(method, "http://app.test/private?token=never-print", nil)
			req.Header.Set("X-Trace-ID", "attacker-trace")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != 500 || rec.Header().Get("Content-Type") != "text/html; charset=utf-8" {
				t.Fatalf("unexpected error response: %d %v", rec.Code, rec.Header())
			}
			if rec.Header().Get("X-Trace-ID") == "" || rec.Header().Get("X-Trace-ID") == "attacker-trace" {
				t.Fatal("panic page must generate its own trace ID")
			}
			if method == http.MethodHead {
				if rec.Body.Len() != 0 {
					t.Fatal("HEAD response wrote a body")
				}
				return
			}
			body := rec.Body.String()
			if !strings.Contains(body, "Custom Operations") || !strings.Contains(body, "Site outage") {
				t.Fatalf("runtime site theme not applied: %s", body)
			}
			for _, secret := range []string{"private-runtime-panic", "never-print", "attacker-trace", "goroutine"} {
				if strings.Contains(body, secret) {
					t.Fatalf("error page leaked %q", secret)
				}
			}
		})
	}
}

func TestPanicPageFallbackAndAudit(t *testing.T) {
	logger, err := audit.New(t.TempDir(), 1, 20, true)
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()
	h := recoverTo500(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Length", "99999")
		w.Header().Set("Refresh", "0;url=https://example.test")
		panic("private-panic-secret")
	}), logger)
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		req := httptest.NewRequest(method, "http://app.test/x", nil)
		req.Header.Set("X-Trace-ID", "attacker-trace")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != 500 || rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("missing secure 500 response: %d %v", rec.Code, rec.Header())
		}
		if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "script-src 'none'") {
			t.Fatal("fallback allows scripts")
		}
		if rec.Header().Get("Content-Encoding") != "" || rec.Header().Get("Refresh") != "" {
			t.Fatal("stale representation metadata retained")
		}
		if trace := rec.Header().Get("X-Trace-ID"); trace == "" || trace == "attacker-trace" {
			t.Fatal("untrusted trace reflected")
		}
		if strings.Contains(rec.Body.String(), "private-panic-secret") || strings.Contains(rec.Body.String(), "attacker-trace") {
			t.Fatal("panic page leaks details")
		}
		if method == http.MethodHead && rec.Body.Len() != 0 {
			t.Fatal("HEAD response wrote body")
		}
		if method == http.MethodGet && !strings.Contains(rec.Body.String(), "FBI") {
			t.Fatal("default branded page missing")
		}
	}
	events := logger.Query(audit.Filter{}, 20)
	if len(events) != 2 {
		t.Fatalf("got %d audit events, want 2", len(events))
	}
	data, err := json.Marshal(events)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "private-panic-secret") || strings.Contains(string(data), "goroutine") {
		t.Fatal("panic detail leaked to audit")
	}
	for _, event := range events {
		if event.RuleID != "internal/panic" || event.Status != 500 {
			t.Fatalf("unexpected panic event: %+v", event)
		}
	}
}

func TestPanicAfterCommitAbortsRealServer(t *testing.T) {
	for _, mode := range []string{"write", "header", "flush", "controller", "copy"} {
		t.Run(mode, func(t *testing.T) {
			h := recoverTo500(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				switch mode {
				case "write":
					_, _ = io.WriteString(w, "partial-response")
				case "header":
					w.WriteHeader(http.StatusAccepted)
				case "flush":
					w.(http.Flusher).Flush()
				case "controller":
					_ = http.NewResponseController(w).Flush()
				case "copy":
					_, _ = w.(io.ReaderFrom).ReadFrom(strings.NewReader("partial-response"))
				}
				panic("private-committed-panic")
			}), nil)
			srv := httptest.NewServer(h)
			defer srv.Close()
			client := srv.Client()
			client.Timeout = 3 * time.Second
			resp, err := client.Get(srv.URL)
			if err != nil {
				return
			} // An unflushed response is discarded on abort.
			defer resp.Body.Close()
			body, readErr := io.ReadAll(resp.Body)
			if readErr == nil {
				t.Fatalf("committed panic completed normally: %d %q", resp.StatusCode, body)
			}
			if resp.StatusCode == 500 || strings.Contains(string(body), "Internal Server Error") || strings.Contains(string(body), "<!DOCTYPE") || strings.Contains(string(body), "private-committed-panic") {
				t.Fatalf("committed response replaced or appended: %d %q", resp.StatusCode, body)
			}
		})
	}
}

func TestPanicAbortSentinelRemainsSilent(t *testing.T) {
	var output bytes.Buffer
	oldOutput := log.Writer()
	log.SetOutput(&output)
	defer log.SetOutput(oldOutput)
	logger, err := audit.New(t.TempDir(), 1, 5, false)
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()
	rec := httptest.NewRecorder()
	h := recoverTo500(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }), logger)
	func() {
		defer func() {
			if got := recover(); got != http.ErrAbortHandler {
				t.Fatalf("got panic %v", got)
			}
		}()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
		t.Error("abort panic was swallowed")
	}()
	if rec.Body.Len() != 0 || output.Len() != 0 || len(logger.Query(audit.Filter{}, 5)) != 0 {
		t.Fatal("abort sentinel produced output or audit event")
	}
}

func TestPanicInformationalHeaderStillAllowsErrorPage(t *testing.T) {
	srv := httptest.NewServer(recoverTo500(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusEarlyHints)
		panic("after-103")
	}), nil))
	defer srv.Close()
	resp, err := srv.Client().Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 500 {
		t.Fatalf("got %d, want 500 after informational response", resp.StatusCode)
	}
}

func TestPanicInvalidStatusStillAllowsErrorPage(t *testing.T) {
	rec := httptest.NewRecorder()
	h := recoverTo500(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(1000) // net/http rejects this without committing headers.
	}), nil)
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != 500 {
		t.Fatalf("got %d after invalid status, want 500", rec.Code)
	}
}

type panicMinimalWriter struct{ header http.Header }

func (w *panicMinimalWriter) Header() http.Header       { return w.header }
func (*panicMinimalWriter) WriteHeader(int)             {}
func (*panicMinimalWriter) Write(b []byte) (int, error) { return len(b), nil }

func TestPanicWriterOptionalInterfacesAndController(t *testing.T) {
	state := &panicResponseWriter{ResponseWriter: &panicMinimalWriter{header: make(http.Header)}}
	w := wrapPanicResponseWriter(state)
	if _, ok := w.(http.Flusher); ok {
		t.Fatal("advertised unsupported Flusher")
	}
	if _, ok := w.(http.Hijacker); ok {
		t.Fatal("advertised unsupported Hijacker")
	}
	if _, ok := w.(http.Pusher); ok {
		t.Fatal("advertised unsupported Pusher")
	}
	if _, ok := w.(io.ReaderFrom); ok {
		t.Fatal("advertised unsupported ReaderFrom")
	}
	if !errors.Is(http.NewResponseController(w).SetWriteDeadline(time.Now()), http.ErrNotSupported) {
		t.Fatal("controller did not unwrap writer")
	}
	if !errors.Is(http.NewResponseController(w).Flush(), http.ErrNotSupported) || state.committed {
		t.Fatal("unsupported flush incorrectly committed the response")
	}
	for _, tls := range []bool{false, true} {
		t.Run(fmt.Sprint("tls=", tls), func(t *testing.T) {
			srv := httptest.NewUnstartedServer(recoverTo500(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				conn, rw, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				defer conn.Close()
				_, _ = fmt.Fprint(rw, "HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nhijacked")
				_ = rw.Flush()
				panic("after-hijack")
			}), nil))
			if tls {
				srv.StartTLS()
			} else {
				srv.Start()
			}
			defer srv.Close()
			resp, err := srv.Client().Get(srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil || string(body) != "hijacked" {
				t.Fatalf("hijacked response changed: %q %v", body, err)
			}
		})
	}
}

func TestPanicWriterHTTP2PreservesCapabilities(t *testing.T) {
	srv := httptest.NewUnstartedServer(recoverTo500(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			t.Error("expected an HTTP/2 request")
		}
		if _, ok := w.(http.Hijacker); ok {
			t.Error("HTTP/2 advertised Hijacker")
		}
		if _, ok := w.(http.Flusher); !ok {
			t.Error("HTTP/2 lost Flusher")
		}
		if _, ok := w.(http.Pusher); !ok {
			t.Error("HTTP/2 lost Pusher")
		}
		_, _ = io.WriteString(w, "http2-stream")
	}), nil))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	resp, err := srv.Client().Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || string(body) != "http2-stream" {
		t.Fatalf("HTTP/2 response failed: %q %v", body, err)
	}
}

// Keep interface signatures checked when the optional forwarding adapters change.
var _ interface {
	Hijack() (net.Conn, *bufio.ReadWriter, error)
} = panicHijacker{}
