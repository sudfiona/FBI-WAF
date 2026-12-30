package site

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"fbiwaf/internal/config"
)

// These fixtures cross two actual HTTP transports so incorrect framing or
// content coding cannot be hidden by httptest.ResponseRecorder.
func TestGatewayTamperResponseMetadata(t *testing.T) {
	for _, useFusion := range []bool{false, true} {
		t.Run(fmt.Sprintf("fusion=%v", useFusion), func(t *testing.T) {
			for _, tc := range []struct {
				name, mode, contentType, encoding string
				body                              string
				status                            int
				observeOnly, cmsOff, newPath      bool
				blocked                           bool
			}{
				{name: "short-origin", body: "changed", blocked: true},
				{name: "long-origin", body: strings.Repeat("changed", 512), blocked: true},
				{name: "identity", body: "changed", encoding: "identity", blocked: true},
				{name: "auto-decoded-gzip", body: "changed", encoding: "auto-gzip", blocked: true},
				{name: "monitor", body: "changed", mode: "monitor"},
				{name: "observe-only", body: "changed", observeOnly: true, blocked: !useFusion},
				{name: "cms-disabled", body: "changed", cmsOff: true, blocked: !useFusion},
				{name: "new-path", body: "changed", newPath: true},
				{name: "approved", body: "reviewed"},
				{name: "css", body: "body{color:red}", contentType: "text/css", blocked: true},
				{name: "javascript", body: "var changed = true;", contentType: "application/javascript", blocked: true},
				{name: "non-text", body: "changed", contentType: "application/octet-stream"},
				{name: "non-200", body: "changed", status: http.StatusCreated},
				{name: "explicit-gzip-skipped", body: "changed", encoding: "gzip"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					contentType := tc.contentType
					if contentType == "" {
						contentType = "text/html"
					}
					status := tc.status
					if status == 0 {
						status = http.StatusOK
					}
					wireBody := []byte(tc.body)
					encoding := tc.encoding
					if encoding == "gzip" || encoding == "auto-gzip" {
						var compressed bytes.Buffer
						zw := gzip.NewWriter(&compressed)
						if _, err := zw.Write(wireBody); err != nil {
							t.Fatal(err)
						}
						if err := zw.Close(); err != nil {
							t.Fatal(err)
						}
						wireBody = compressed.Bytes()
						encoding = "gzip"
					}
					metadata := map[string]string{
						"ETag": `"origin"`, "Last-Modified": "Mon, 01 Jan 2024 00:00:00 GMT",
						"Content-MD5": "origin-md5", "Digest": "sha-256=origin",
						"Content-Digest": "sha-256=:b3JpZ2lu:", "Repr-Digest": "sha-256=:b3JpZ2lu:",
						"Content-Range": "bytes 0-6/100", "Accept-Ranges": "bytes",
						"Content-Location": "/origin.html", "Content-Language": "en",
						"Content-Disposition": `attachment; filename="origin.html"`,
						"Expires":             "Wed, 01 Jan 2031 00:00:00 GMT", "Age": "60", "Vary": "Accept-Language",
					}
					trace := make(chan string, 1)
					origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
						trace <- req.Header.Get("X-Trace-ID")
						for key, value := range metadata {
							w.Header().Set(key, value)
						}
						w.Header().Set("X-Trace-ID", "forged-origin")
						w.Header().Set("X-Origin-Custom", "retained")
						w.Header().Set("Cache-Control", "public, max-age=3600")
						w.Header().Set("Content-Type", contentType)
						w.Header().Set("Content-Length", strconv.Itoa(len(wireBody)))
						if encoding != "" {
							w.Header().Set("Content-Encoding", encoding)
						}
						w.WriteHeader(status)
						_, _ = w.Write(wireBody)
					}))
					defer origin.Close()
					rt := responseMetadataRuntime(t, origin.URL, useFusion, "")
					s := rt.sites[0]
					s.Cfg.LinkCrypt = false
					if tc.mode != "" {
						s.Cfg.Mode = config.Mode(tc.mode)
					}
					if useFusion {
						p := s.Cfg.Fusion.Clone()
						p.ObserveOnly = tc.observeOnly
						p.EnableCMSHarden = !tc.cmsOff
						if err := rt.Fusion().SetPolicy(s.Cfg.ID, p); err != nil {
							t.Fatal(err)
						}
					}
					tp, err := OpenTamper(filepath.Join(t.TempDir(), "baseline.json"))
					if err != nil {
						t.Fatal(err)
					}
					if !tc.newPath {
						if err := tp.Approve("/index.html", []byte("reviewed")); err != nil {
							t.Fatal(err)
						}
					}
					s.tamper = tp
					gateway := httptest.NewServer(rt)
					defer gateway.Close()
					transport := &http.Transport{DisableCompression: true}
					defer transport.CloseIdleConnections()
					client := &http.Client{Transport: transport}
					req, err := http.NewRequest(http.MethodGet, gateway.URL+"/index.html", nil)
					if err != nil {
						t.Fatal(err)
					}
					if tc.encoding == "gzip" {
						req.Header.Set("Accept-Encoding", "gzip")
					}
					req.Header.Set("X-Trace-ID", "forged-client")
					resp, err := client.Do(req)
					if err != nil {
						t.Fatal(err)
					}
					body, readErr := io.ReadAll(resp.Body)
					_ = resp.Body.Close()
					if readErr != nil {
						t.Fatalf("response body framing/coding failed: %v", readErr)
					}
					gotTrace := resp.Header.Get("X-Trace-ID")
					if gotTrace == "" || gotTrace == "forged-client" || gotTrace == "forged-origin" || gotTrace != <-trace {
						t.Fatalf("gateway trace was lost or replaced: %q", gotTrace)
					}
					if got := resp.Header.Get("Content-Length"); got != strconv.Itoa(len(body)) {
						t.Errorf("Content-Length=%q body bytes=%d", got, len(body))
					}
					if resp.Header.Get("X-Origin-Custom") != "retained" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
						t.Errorf("custom/security headers lost: %v", resp.Header)
					}
					if tc.blocked {
						if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("X-FBI-WAF") != "tampered" || !strings.Contains(string(body), "FBI-WAF") || !strings.Contains(string(body), "这次访问已被安全保护拦截") {
							t.Fatalf("replacement failed: status=%d headers=%v body=%q", resp.StatusCode, resp.Header, body)
						}
						for key := range metadata {
							if got := resp.Header.Get(key); got != "" {
								t.Errorf("replacement retained origin %s=%q", key, got)
							}
						}
						if resp.Header.Get("Content-Encoding") != "" || resp.Header.Get("Content-Type") != "text/html; charset=utf-8" || resp.Header.Get("Cache-Control") != "no-store" {
							t.Errorf("replacement coding/type/cache incorrect: %v", resp.Header)
						}
					} else {
						if resp.StatusCode != status || !bytes.Equal(body, wireBody) || resp.Header.Get("X-FBI-WAF") == "tampered" {
							t.Fatalf("pass-through altered: status=%d body=%q", resp.StatusCode, body)
						}
						for key, want := range metadata {
							if got := resp.Header.Get(key); got != want {
								t.Errorf("pass-through %s=%q want %q", key, got, want)
							}
						}
						if resp.Header.Get("Content-Encoding") != encoding || resp.Header.Get("Content-Type") != contentType || resp.Header.Get("Cache-Control") != "public, max-age=3600" {
							t.Errorf("pass-through coding/type/cache changed: %v", resp.Header)
						}
					}
				})
			}
		})
	}
}
