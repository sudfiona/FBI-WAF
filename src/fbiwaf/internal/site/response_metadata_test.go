package site

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
	"fbiwaf/internal/fusion"
	"fbiwaf/internal/rules"
)

func responseMetadataRuntime(t *testing.T, origin string, useFusion bool, rule string) *Runtime {
	t.Helper()
	logger, err := audit.New(filepath.Join(t.TempDir(), "audit"), 1, 100, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logger.Close() })
	engine := rules.New(rules.Options{})
	engine.Load(map[string]string{"metadata.conf": rule})
	if errs := engine.Stats().Errors; len(errs) != 0 {
		t.Fatal(errs)
	}
	s := config.Site{ID: "metadata", Name: "metadata", Domains: []string{"*"}, Upstream: origin, LinkCrypt: true}
	if useFusion {
		p := fusion.DefaultPolicy()
		p.EnableSemantic = false
		s.Fusion = &p
	}
	rt := New(&config.Config{Mode: "block", Sites: []config.Site{s}}, engine, logger)
	t.Cleanup(rt.Close)
	return rt
}

// Origin and gateway both use actual HTTP transport. Raw origin headers on
// no-content responses avoid net/http.Server removing legal 304 metadata before
// it reaches the gateway, and let us distinguish absent length from zero.
func TestGatewayResponseMetadata(t *testing.T) {
	const representation = `<html><a href="https://example.test/docs">documentation</a></html>`
	for _, useFusion := range []bool{false, true} {
		t.Run(fmt.Sprintf("fusion=%v", useFusion), func(t *testing.T) {
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.Method == http.MethodHead || req.URL.Path == "/no-content" || strings.HasPrefix(req.URL.Path, "/not-modified") || req.URL.Path == "/reset-content" {
					status, length := 200, ""
					switch req.URL.Path {
					case "/head-length":
						length = "12345"
					case "/no-content":
						status = http.StatusNoContent
					case "/not-modified-length":
						status, length = http.StatusNotModified, "12345"
					case "/not-modified":
						status = http.StatusNotModified
					case "/reset-content":
						status, length = http.StatusResetContent, "0"
					}
					conn, rw, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Error(err)
						return
					}
					defer conn.Close()
					fmt.Fprintf(rw, "HTTP/1.1 %d %s\r\nConnection: close\r\nETag: \"origin\"\r\nContent-MD5: original-digest\r\nDigest: sha-256=original\r\n", status, http.StatusText(status))
					if length != "" {
						fmt.Fprintf(rw, "Content-Length: %s\r\n", length)
					}
					if req.URL.Path == "/head-length" {
						fmt.Fprint(rw, "Content-Type: text/html\r\n")
					}
					fmt.Fprint(rw, "\r\n")
					_ = rw.Flush()
					return
				}
				w.Header().Set("ETag", `"origin"`)
				w.Header().Set("Content-MD5", "original-digest")
				w.Header().Set("Digest", "sha-256=original")
				if req.URL.Path == "/rewrite" {
					w.Header().Set("Content-Type", "text/html")
					_, _ = io.WriteString(w, representation)
					return
				}
				w.Header().Set("Content-Type", "text/plain")
				_, _ = io.WriteString(w, "unchanged")
			}))
			defer origin.Close()
			rt := responseMetadataRuntime(t, origin.URL, useFusion, "")
			// Approving nonempty HTML makes HEAD's empty transport body a real
			// false-positive regression for the former tamper.Check behavior.
			tp, err := OpenTamper(filepath.Join(t.TempDir(), "baseline.json"))
			if err != nil {
				t.Fatal(err)
			}
			if err := tp.Approve("/head-length", []byte(representation)); err != nil {
				t.Fatal(err)
			}
			rt.sites[0].tamper = tp
			rt.sites[0].Cfg.Dynamic = true
			gateway := httptest.NewServer(rt)
			defer gateway.Close()
			for _, tc := range []struct {
				method, path, length string
				status               int
			}{
				{http.MethodHead, "/head-length", "12345", 200},
				{http.MethodHead, "/head-no-length", "", 200},
				{http.MethodGet, "/no-content", "", 204},
				{http.MethodHead, "/no-content", "", 204},
				{http.MethodGet, "/not-modified-length", "12345", 304},
				{http.MethodGet, "/not-modified", "", 304},
				{http.MethodGet, "/reset-content", "0", 205},
			} {
				t.Run(tc.method+tc.path, func(t *testing.T) {
					req, _ := http.NewRequest(tc.method, gateway.URL+tc.path, nil)
					resp, err := gateway.Client().Do(req)
					if err != nil {
						t.Fatal(err)
					}
					defer resp.Body.Close()
					body, err := io.ReadAll(resp.Body)
					if err != nil || len(body) != 0 || resp.StatusCode != tc.status {
						t.Fatalf("status=%d body=%q error=%v", resp.StatusCode, body, err)
					}
					// Go's server may omit legal 304 Content-Length. It must never
					// replace representation metadata with a fabricated zero.
					got := resp.Header.Get("Content-Length")
					if got != tc.length && !(tc.status == 304 && got == "") {
						t.Fatalf("Content-Length=%q want %q", got, tc.length)
					}
					if resp.Header.Get("ETag") != `"origin"` || resp.Header.Get("Content-MD5") != "original-digest" || resp.Header.Get("Digest") != "sha-256=original" {
						t.Fatalf("no-body validators changed: %v", resp.Header)
					}
					if resp.Header.Get("X-FBI-WAF-Dynamic") != "" || resp.Header.Get("X-FBI-WAF-LinkCrypt") != "" {
						t.Fatalf("no-body response was rewritten: %v", resp.Header)
					}
				})
			}
			for _, path := range []string{"/unchanged", "/rewrite"} {
				resp, err := gateway.Client().Get(gateway.URL + path)
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if err != nil || resp.StatusCode != 200 || resp.Header.Get("Content-Length") != strconv.Itoa(len(body)) {
					t.Fatalf("GET %s status=%d length=%q bodylen=%d err=%v", path, resp.StatusCode, resp.Header.Get("Content-Length"), len(body), err)
				}
				if path == "/unchanged" {
					if string(body) != "unchanged" || resp.Header.Get("ETag") != `"origin"` {
						t.Fatal("unchanged GET metadata altered")
					}
				} else if string(body) == representation || resp.Header.Get("ETag") != "" || resp.Header.Get("Content-MD5") != "" || resp.Header.Get("Digest") != "" {
					t.Fatalf("rewritten GET length/validators incorrect: %v", resp.Header)
				}
			}
			if alerts := rt.Fusion().Alerts(); len(alerts) != 0 {
				t.Fatalf("empty response generated alerts: %+v", alerts)
			}
		})
	}
}

func TestGatewayHeadRetainsLegacyResponseHeaderRules(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Length", "12345")
		w.Header().Set("X-Test-Blocked", "yes")
		w.WriteHeader(http.StatusOK)
	}))
	defer origin.Close()
	rt := responseMetadataRuntime(t, origin.URL, false, `SecRule RESPONSE_HEADERS:X-Test-Blocked "@streq yes" "id:991234,phase:3,deny,status:403,log,msg:'metadata test header',severity:'CRITICAL'"`)
	gateway := httptest.NewServer(rt)
	defer gateway.Close()
	req, _ := http.NewRequest(http.MethodHead, gateway.URL+"/header-rule", nil)
	resp, err := gateway.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("HEAD skipped phase-3 header rule: status=%d", resp.StatusCode)
	}
}
