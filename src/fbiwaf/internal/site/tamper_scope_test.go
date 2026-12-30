package site

import (
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
	"fbiwaf/internal/fusion"
	"fbiwaf/internal/rules"
)

// Existing approved paths outside the configured scope must not accidentally
// block dynamic responses. Both hops use real HTTP transports.
func TestGatewayTamperConfiguredScope(t *testing.T) {
	for _, useFusion := range []bool{false, true} {
		name := "legacy"
		if useFusion {
			name = "fusion"
		}
		t.Run(name, func(t *testing.T) {
			t.Setenv("FBIWAF_DATA_DIR", t.TempDir())
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				w.Header().Set("Content-Type", "text/html")
				_, _ = io.WriteString(w, "current")
			}))
			defer origin.Close()
			cfg := config.Default()
			cfg.Mode = config.ModeBlock
			cfg.Sites = []config.Site{{ID: "scope", Name: "scope", Domains: []string{"*"}, Upstream: origin.URL, Tamper: true, TamperGlob: []string{"/static/*", "/中文/*.html"}}}
			if useFusion {
				p := fusion.DefaultPolicy()
				p.EnableSemantic, p.EnableRuleEngine, p.EnableBotCC = false, false, false
				cfg.Sites[0].Fusion = &p
			}
			logger, err := audit.New(filepath.Join(t.TempDir(), "audit"), 1, 100, false)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = logger.Close() })
			rt := New(cfg, rules.New(rules.Options{}), logger)
			t.Cleanup(rt.Close)
			for _, path := range []string{"/static/index.html", "/dynamic.html", "/static/sub/index.html", "/中文/首页.html", "/a.html", "/%61.html"} {
				if err := rt.ApproveTamperBaseline("scope", path, []byte("approved")); err != nil {
					t.Fatal(err)
				}
			}
			gateway := httptest.NewServer(rt)
			defer gateway.Close()
			for _, tc := range []struct {
				path   string
				status int
			}{
				{"/static/index.html?cache=1", 503},
				{"/dynamic.html", 200},
				{"/static/sub/index.html", 200},
				{"/%E4%B8%AD%E6%96%87/%E9%A6%96%E9%A1%B5.html", 503},
				{"/static/unapproved.html", 200},
				{"/%2561.html", 200},
			} {
				t.Run(tc.path, func(t *testing.T) {
					resp, err := gateway.Client().Get(gateway.URL + tc.path)
					if err != nil {
						t.Fatal(err)
					}
					body, err := io.ReadAll(resp.Body)
					_ = resp.Body.Close()
					if err != nil || resp.StatusCode != tc.status {
						t.Fatalf("status=%d want=%d error=%v", resp.StatusCode, tc.status, err)
					}
					if tc.status == 200 && string(body) != "current" {
						t.Fatalf("out-of-scope body changed: %q", body)
					}
				})
			}
			// Reload uses new scope immediately without deleting existing approvals.
			cfg.Sites[0].TamperGlob = []string{"/dynamic.html", "/a.html"}
			if err := rt.ReloadChecked(cfg); err != nil {
				t.Fatal(err)
			}
			for _, tc := range []struct {
				path   string
				status int
			}{{"/dynamic.html", 503}, {"/static/index.html", 200}, {"/%61.html", 503}, {"/%2561.html", 200}} {
				resp, err := gateway.Client().Get(gateway.URL + tc.path)
				if err != nil {
					t.Fatal(err)
				}
				_, err = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if err != nil || resp.StatusCode != tc.status {
					t.Fatalf("reload path=%s status=%d error=%v", tc.path, resp.StatusCode, err)
				}
			}
		})
	}
}

func TestTamperScopeReloadRejectsInvalidSnapshot(t *testing.T) {
	t.Setenv("FBIWAF_DATA_DIR", t.TempDir())
	cfg := config.Default()
	cfg.Sites = []config.Site{{ID: "scope", Name: "scope", Domains: []string{"*"}, Upstream: "http://127.0.0.1:1", Tamper: true, TamperGlob: []string{"/static/*"}}}
	rt := New(cfg, rules.New(rules.Options{}), nil)
	t.Cleanup(rt.Close)
	// Active request matching must not alias the caller's configuration slice.
	cfg.Sites[0].TamperGlob[0] = "/mutated"
	if got := rt.Sites()[0].Cfg.TamperGlob[0]; got != "/static/*" {
		t.Fatalf("active scope aliases caller: %q", got)
	}
	next := *cfg
	next.Sites = append([]config.Site(nil), cfg.Sites...)
	next.Sites[0].TamperGlob = []string{"/bad["}
	if err := rt.ReloadChecked(&next); err == nil {
		t.Fatal("reload accepted invalid scope")
	}
	status, ok := rt.TamperBaselineSnapshot("scope", 100)
	if !ok || status.ScopeMode != "url_path_globs" || len(status.PathGlobs) != 1 || status.PathGlobs[0] != "/static/*" {
		t.Fatalf("rejected reload changed scope: %+v", status)
	}
}
