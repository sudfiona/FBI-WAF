package site

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"fbiwaf/internal/config"
	"fbiwaf/internal/responsepage"
)

func readPage(t *testing.T, client *http.Client, method, target string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Trace-ID", "forged-client")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(body)
}

func assertPage(t *testing.T, resp *http.Response, body string, status int, marker string) {
	t.Helper()
	if resp.StatusCode != status || !strings.Contains(body, marker) {
		t.Fatalf("page status=%d expected=%d marker=%q body=%q", resp.StatusCode, status, marker, body)
	}
	trace := resp.Header.Get("X-Trace-ID")
	if trace == "" || trace == "forged-client" || !strings.Contains(body, trace) {
		t.Fatalf("missing trusted trace: %q body=%q", trace, body)
	}
	if resp.Header.Get("Content-Length") != strconv.Itoa(len(body)) || resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Content-Type") != "text/html; charset=utf-8" {
		t.Fatalf("page framing/cache/type: %v", resp.Header)
	}
	if !strings.Contains(resp.Header.Get("Content-Security-Policy"), "script-src 'none'") || resp.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("page security headers: %v", resp.Header)
	}
}

func TestGatewayBrandedResponsePages(t *testing.T) {
	for _, fused := range []bool{false, true} {
		t.Run(fmt.Sprint("fusion=", fused), func(t *testing.T) {
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				w.Header().Set("X-Origin", "pass")
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, "origin-owned-404")
			}))
			defer origin.Close()
			rule := `SecRule REQUEST_URI "@streq /denied" "id:918060,phase:1,deny,status:403,severity:'CRITICAL',msg:'private-rule-detail'"`
			rt := responseMetadataRuntime(t, origin.URL, fused, rule)
			rt.sites[0].Cfg.LinkCrypt = false
			if fused {
				p := rt.fusion.Policy(rt.sites[0].Cfg.ID)
				p.AutoBanTTLSec = 0
				if err := rt.fusion.SetPolicy(rt.sites[0].Cfg.ID, p); err != nil {
					t.Fatal(err)
				}
			}
			global := responsepage.Config{BrandName: "Global Security", BlockHTML: `<main>{{brand_name}}|{{status}}|{{trace_id}}</main>`, ErrorHTML: `<main>Global error|{{status}}|{{trace_id}}</main>`}
			rt.cfg.ResponsePages = global
			gateway := httptest.NewServer(rt)
			defer gateway.Close()
			client := gateway.Client()
			resp, body := readPage(t, client, "GET", gateway.URL+"/denied")
			assertPage(t, resp, body, 403, "Global Security")
			if strings.Contains(body, "private-rule-detail") {
				t.Fatal("rule message leaked")
			}
			override := responsepage.Config{BrandName: `<Brand & "Team">`, BlockHTML: `<main>{{brand_name}}|{{status}}|{{trace_id}}</main>`}
			rt.sites[0].Cfg.ResponsePages = &override
			resp, body = readPage(t, client, "GET", gateway.URL+"/denied")
			assertPage(t, resp, body, 403, "&lt;Brand &amp;")
			if strings.Contains(body, `<Brand`) || strings.Contains(body, "Global Security") {
				t.Fatal("unsafe escaping or incomplete site override")
			}
			rt.sites[0].Cfg.ResponsePages = &responsepage.Config{}
			resp, body = readPage(t, client, "GET", gateway.URL+"/denied")
			assertPage(t, resp, body, 403, "FBI-WAF")
			head, headBody := readPage(t, client, "HEAD", gateway.URL+"/denied")
			if head.StatusCode != 403 || headBody != "" || head.Header.Get("Content-Length") != resp.Header.Get("Content-Length") {
				t.Fatalf("HEAD page mismatch: %d %v %q", head.StatusCode, head.Header, headBody)
			}
			resp, body = readPage(t, client, "GET", gateway.URL+"/normal")
			if resp.StatusCode != 404 || body != "origin-owned-404" || resp.Header.Get("X-Origin") != "pass" {
				t.Fatal("origin business error was replaced")
			}
		})
	}
}

func TestGatewayEarlyErrorPages(t *testing.T) {
	rt := responseMetadataRuntime(t, "http://127.0.0.1:1", false, "")
	rt.sites[0].Cfg.Domains = []string{"configured.test"}
	rt.cfg.ResponsePages = responsepage.Config{ErrorHTML: `<main>Global error {{status}} {{trace_id}}</main>`}
	rt.sites[0].Cfg.ResponsePages = &responsepage.Config{ErrorHTML: `<main>Site error {{status}} {{trace_id}}</main>`}
	server := httptest.NewServer(rt)
	defer server.Close()
	for _, tc := range []struct {
		name, path, host, marker string
		status                   int
		drain                    bool
	}{
		{"unmatched", "/", "unknown.test", "Global error", 421, false},
		{"bad-link", "/.fbiwaf/go/notvalid", "configured.test", "Site error", 400, false},
		{"challenge-rejected", "/.fbiwaf/challenge", "configured.test", "Site error", 400, false},
		{"solve-rejected", "/.fbiwaf/solve", "configured.test", "Site error", 403, false},
		{"upstream-unavailable", "/", "configured.test", "Site error", 502, false},
		{"maintenance", "/", "configured.test", "Site error", 503, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt.draining.Store(tc.drain)
			req, _ := http.NewRequest("GET", server.URL+tc.path, nil)
			req.Host = tc.host
			resp, err := server.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			assertPage(t, resp, string(body), tc.status, tc.marker)
			if tc.drain && resp.Header.Get("Retry-After") != "1" {
				t.Fatal("maintenance retry header lost")
			}
		})
	}
}

func TestGatewayOutboundReplacementPage(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Disposition", `attachment; filename="private.html"`)
		w.Header().Set("ETag", `"private-version"`)
		w.Header().Set("Cache-Control", "public,max-age=500")
		w.Header().Set("Content-Security-Policy", "default-src 'none'")
		w.Header().Set("Set-Cookie", "origin=must-not-escape")
		_, _ = io.WriteString(w, "private-content")
	}))
	defer origin.Close()
	rt := responseMetadataRuntime(t, origin.URL, false, `SecRule RESPONSE_BODY "@contains private-content" "id:918061,phase:4,deny,status:403,msg:'private-rule'"`)
	rt.sites[0].Cfg.ResponsePages = &responsepage.Config{BlockHTML: `<main>outbound-custom {{status}} {{trace_id}}</main>`}
	gateway := httptest.NewServer(rt)
	defer gateway.Close()
	resp, body := readPage(t, gateway.Client(), "GET", gateway.URL+"/")
	assertPage(t, resp, body, 403, "outbound-custom")
	for _, key := range []string{"ETag", "Content-Disposition", "Set-Cookie"} {
		if resp.Header.Get(key) != "" {
			t.Fatalf("origin metadata %s retained", key)
		}
	}
	if strings.Contains(body, "private-") {
		t.Fatal("private origin content or rule leaked")
	}
}

func TestResponsePageReloadRejectsInvalidSnapshot(t *testing.T) {
	rt := responseMetadataRuntime(t, "http://127.0.0.1:1", false, "")
	old := rt.Config()
	for _, siteOverride := range []bool{false, true} {
		cfg := *old
		cfg.Sites = append([]config.Site(nil), old.Sites...)
		invalid := responsepage.Config{AccentColor: "red;display:none"}
		if siteOverride {
			cfg.Sites[0].ResponsePages = &invalid
		} else {
			cfg.ResponsePages = invalid
		}
		if err := rt.ReloadChecked(&cfg); err == nil || rt.Config() != old {
			t.Fatal("invalid response page snapshot was published")
		}
	}
}
