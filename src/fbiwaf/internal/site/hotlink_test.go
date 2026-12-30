package site

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
	"fbiwaf/internal/fusion"
	"fbiwaf/internal/rules"
)

func TestHotlinkGatewayOriginsAndModes(t *testing.T) {
	for _, fused := range []bool{false, true} {
		for _, tc := range []struct {
			name, method, target, mode, runMode string
			referers                            []string
			allowEmpty, disabled, cmsOff        bool
			observeOnly, whitelist, denied      bool
		}{
			{name: "foreign", referers: []string{"https://foreign.example/page?token=hotlink-private"}, denied: true},
			{name: "trusted_query", referers: []string{"https://trusted.example/page?token=hotlink-private"}},
			{name: "uppercase_default_port", referers: []string{"HTTPS://TRUSTED.EXAMPLE:443/page"}},
			{name: "nondefault_port", referers: []string{"https://trusted.example:8443/page"}, denied: true},
			{name: "explicit_alternate", referers: []string{"http://cdn.example:8080/page"}},
			{name: "different_scheme", referers: []string{"http://trusted.example/page"}, denied: true},
			{name: "suffix", referers: []string{"https://trusted.example.evil.invalid/page"}, denied: true},
			{name: "userinfo", referers: []string{"https://trusted.example:hotlink-private@foreign.example/page"}, denied: true},
			{name: "trusted_host_untrusted_userinfo", referers: []string{"https://user:hotlink-private@trusted.example/page"}, denied: true},
			{name: "relative", referers: []string{"/page"}, denied: true},
			{name: "fragment", referers: []string{"https://trusted.example/#hotlink-private"}, denied: true},
			{name: "empty_fragment", referers: []string{"https://trusted.example/page#"}, denied: true},
			{name: "backslash_path", referers: []string{"https://trusted.example/path\\file"}, denied: true},
			{name: "embedded_space", referers: []string{"https://trusted.example/a b"}, denied: true},
			{name: "empty_denied", denied: true},
			{name: "empty_allowed", allowEmpty: true},
			{name: "two_headers", referers: []string{"https://trusted.example/page", "https://foreign.example/page"}, denied: true},
			{name: "oversize", referers: []string{"https://trusted.example/" + strings.Repeat("x", 8192)}, denied: true},
			{name: "outside_scope", target: "/public/image.png", referers: []string{"https://foreign.example/page"}},
			{name: "scope_no_recursive_glob", target: "/assets/nested/image.png", referers: []string{"https://foreign.example/page"}},
			{name: "encoded_scope", target: "/%61ssets/image.png", referers: []string{"https://foreign.example/page"}, denied: true},
			{name: "no_double_decode", target: "/%2561ssets/image.png", referers: []string{"https://foreign.example/page"}},
			{name: "head", method: "HEAD", referers: []string{"https://foreign.example/page"}, denied: true},
			{name: "post_not_resource_fetch", method: "POST", referers: []string{"https://foreign.example/page"}},
			{name: "monitor", mode: "monitor", referers: []string{"https://foreign.example/page"}, denied: true},
			{name: "off", mode: "off", referers: []string{"https://foreign.example/page"}},
			{name: "mirror", runMode: "mirror", referers: []string{"https://foreign.example/page"}, denied: true},
			{name: "cloud", runMode: "cloud_gateway", referers: []string{"https://foreign.example/page"}, denied: true},
			{name: "feature_disabled", disabled: true, referers: []string{"https://foreign.example/page"}},
			{name: "cms_disabled", cmsOff: true, referers: []string{"https://foreign.example/page"}, denied: !fused},
			{name: "observe_policy", observeOnly: true, referers: []string{"https://foreign.example/page"}, denied: true},
			{name: "whitelisted", whitelist: true, referers: []string{"https://foreign.example/page"}},
		} {
			t.Run(fmt.Sprintf("fusion_%t/%s", fused, tc.name), func(t *testing.T) {
				var calls atomic.Int32
				origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					calls.Add(1)
					_, _ = io.WriteString(w, "hotlink-origin-ok")
				}))
				t.Cleanup(origin.Close)
				log, err := audit.New(t.TempDir(), 1, 100, false)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = log.Close() })
				p := fusion.DefaultPolicy()
				p.EnableSemantic = false
				p.EnableCMSHarden = !tc.cmsOff
				p.ObserveOnly = tc.observeOnly
				st := config.Site{ID: "hotlink", Domains: []string{"*"}, Upstream: origin.URL, Mode: config.Mode(tc.mode), RunMode: tc.runMode, Hotlink: config.Hotlink{Enabled: !tc.disabled, PathGlobs: []string{"/assets/*"}, AllowedOrigins: []string{"https://trusted.example", "http://cdn.example:8080"}, AllowEmptyReferer: tc.allowEmpty}}
				if tc.whitelist {
					st.Whitelist = []string{"127.0.0.1"}
				}
				if fused {
					st.Fusion = &p
				}
				rt := New(&config.Config{Mode: "block", Sites: []config.Site{st}}, rules.New(rules.Options{}), log)
				t.Cleanup(rt.Close)
				gateway := httptest.NewServer(rt)
				t.Cleanup(gateway.Close)
				method, target := tc.method, tc.target
				if method == "" {
					method = "GET"
				}
				if target == "" {
					target = "/assets/image.png"
				}
				req, err := http.NewRequest(method, gateway.URL+target, nil)
				if err != nil {
					t.Fatal(err)
				}
				for _, ref := range tc.referers {
					req.Header.Add("Referer", ref)
				}
				client := gateway.Client()
				client.Timeout = 5 * time.Second
				resp, err := client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				gateway.Close()
				if err != nil {
					t.Fatal(err)
				}
				want, wantCalls := http.StatusOK, int32(1)
				if tc.denied && tc.mode != "monitor" && !(fused && tc.observeOnly) {
					want, wantCalls = http.StatusForbidden, 0
				}
				if tc.runMode == "mirror" {
					want, wantCalls = http.StatusNoContent, 0
				}
				if resp.StatusCode != want || calls.Load() != wantCalls {
					t.Fatalf("status=%d want=%d origin_calls=%d want=%d", resp.StatusCode, want, calls.Load(), wantCalls)
				}
				if method == "HEAD" && len(body) != 0 {
					t.Error("HEAD returned a response body")
				}
				events := log.Recent(2)
				if len(events) != 1 {
					t.Fatalf("audit count=%d", len(events))
				}
				if tc.denied && (events[0].RuleID != "cms/hotlink" || events[0].Findings != 1 || events[0].ScoreOnly) {
					t.Errorf("missing hotlink finding: %+v", events[0])
				}
				if !tc.denied && events[0].Findings != 0 {
					t.Errorf("unexpected finding: %+v", events[0])
				}
				if bans := rt.Fusion().Bans(); len(bans) != 0 {
					t.Errorf("resource policy created IP bans: %+v", bans)
				}
				alerts := rt.Fusion().Alerts()
				if fused && tc.denied && len(alerts) != 1 {
					t.Errorf("expected one unified alert, got %d", len(alerts))
				}
				encoded, _ := json.Marshal(struct{ Events, Alerts any }{events, alerts})
				if strings.Contains(string(encoded), "hotlink-private") {
					t.Error("Referer credentials/query leaked into audit or alerts")
				}
			})
		}
	}
}

func TestHotlinkReloadAndSnapshot(t *testing.T) {
	var calls atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer origin.Close()
	log, err := audit.New(t.TempDir(), 1, 100, false)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	makeConfig := func() *config.Config {
		return &config.Config{Mode: "block", Sites: []config.Site{{ID: "hotlink", Domains: []string{"*"}, Upstream: origin.URL, Hotlink: config.Hotlink{Enabled: true, PathGlobs: []string{"/assets/*"}, AllowedOrigins: []string{"https://trusted.example"}}}}}
	}
	cfg := makeConfig()
	rt := New(cfg, rules.New(rules.Options{}), log)
	defer rt.Close()
	// Published site fields must not alias the caller's slice backing arrays.
	cfg.Sites[0].Hotlink.PathGlobs[0] = "/else/*"
	cfg.Sites[0].Hotlink.AllowedOrigins[0] = "https://foreign.example"
	get := func() int {
		req := httptest.NewRequest("GET", "http://test.local/assets/a.png", nil)
		req.Header.Set("Referer", "https://foreign.example/page")
		rr := httptest.NewRecorder()
		rt.ServeHTTP(rr, req)
		return rr.Code
	}
	if got := get(); got != http.StatusForbidden {
		t.Fatalf("caller slice changed published policy: %d", got)
	}
	for _, invalid := range []config.Hotlink{
		{Enabled: true},
		{Enabled: true, PathGlobs: []string{"/assets/*"}, AllowedOrigins: []string{"https://trusted.example/path"}},
		{Enabled: false, PathGlobs: []string{"/bad["}},
	} {
		rejected := makeConfig()
		rejected.Sites[0].Hotlink = invalid
		if err := rt.ReloadChecked(rejected); err == nil {
			t.Error("checked reload accepted invalid hotlink configuration")
		}
		if got := get(); got != http.StatusForbidden || calls.Load() != 0 {
			t.Errorf("rejected reload changed active policy: status=%d calls=%d", got, calls.Load())
		}
	}
	next := makeConfig()
	next.Sites[0].Hotlink.AllowedOrigins = []string{"https://foreign.example"}
	if err := rt.ReloadChecked(next); err != nil {
		t.Fatal(err)
	}
	if got := get(); got != http.StatusOK || calls.Load() != 1 {
		t.Fatalf("reload did not allow origin: status=%d calls=%d", got, calls.Load())
	}
}
