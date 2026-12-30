package site

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
	"fbiwaf/internal/fusion"
	"fbiwaf/internal/rules"
)

func TestPathTransformGateway(t *testing.T) {
	for _, fixture := range []struct {
		name, transform, input, canonical, miss string
		inputBlocks                             bool
	}{
		{"standard_unix", "normalizePath", "/docs//draft/../private/", "/docs/private/", "/docs/private", true},
		{"standard_windows", "normalizePathWin", `\docs\\draft\..\private\`, "/docs/private/", "/docs/private", true},
		{"british_unix", "normalisePath", "/docs//draft/../private/", "/docs/private/", "/docs/private", true},
		{"british_windows", "normalisePathWin", `\docs\\draft\..\private\`, "/docs/private/", "/docs/private", true},
		{"legacy_win32", "normalisePathWin32", `\docs\\draft\..\private\`, "/docs/private/", "/docs/private", true},
		{"relative", "normalizePath", "assets//draft/../private/", "assets/private/", "/assets/private/", true},
		{"leading_parent", "normalizePath", "../../draft/../private/", "../../private/", "private/", true},
		{"unix_backslash_literal", "normalisePath", `/docs\draft\..\private/`, "/docs/private/", "/docs/private", false},
	} {
		for _, fused := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/fusion_%t", fixture.name, fused), func(t *testing.T) {
				var calls atomic.Int32
				origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					_, _ = io.WriteString(w, r.RequestURI)
				}))
				t.Cleanup(origin.Close)
				logger, err := audit.New(t.TempDir(), 1, 100, false)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = logger.Close() })
				body := fmt.Sprintf(`SecRule ARGS:token "@streq %s" "id:918070,phase:2,t:none,t:%s,deny,status:403,log,msg:'path transform gateway fixture',severity:'CRITICAL'"`, fixture.canonical, fixture.transform)
				engine := rules.New(rules.Options{})
				engine.Load(map[string]string{"path-transform.conf": body})
				if errs := engine.Stats().Errors; len(errs) != 0 {
					t.Fatal(errs)
				}
				var policy *fusion.Policy
				if fused {
					p := fusion.DefaultPolicy()
					p.EnableSemantic = false
					p.AutoBanTTLSec = 0
					policy = &p
				}
				rt := New(&config.Config{Mode: "block", Sites: []config.Site{{ID: "path-transform", Domains: []string{"*"}, Upstream: origin.URL, Fusion: policy}}}, engine, logger)
				t.Cleanup(rt.Close)
				gateway := httptest.NewServer(rt)
				t.Cleanup(gateway.Close)
				client := gateway.Client()
				client.Timeout = 5 * time.Second
				wantEvents := make(map[string]bool)
				for i, tc := range []struct {
					name, value string
					block       bool
				}{
					{"near_miss", fixture.miss, false},
					{"canonical", fixture.canonical, true},
					{"transformed", fixture.input, fixture.inputBlocks},
					{"after_hit_near_miss", fixture.miss, false},
				} {
					// Keep data in ARGS to avoid URL path cleaning. Escape dots to isolate
					// normalization from the gateway's raw-target dot-dot protocol check.
					token := strings.ReplaceAll(url.QueryEscape(tc.value), ".", "%2e")
					uri := fmt.Sprintf("/path-transform//wire/%%2e/%d?token=%s&keep=%%2f+%%20", i, token)
					wantEvents[uri] = tc.block
					before := calls.Load()
					resp, err := client.Get(gateway.URL + uri)
					if err != nil {
						t.Fatal(err)
					}
					got, readErr := io.ReadAll(resp.Body)
					_ = resp.Body.Close()
					wantStatus, wantCalls := http.StatusOK, before+1
					if tc.block {
						wantStatus, wantCalls = http.StatusForbidden, before
					}
					if readErr != nil || resp.StatusCode != wantStatus || calls.Load() != wantCalls {
						t.Errorf("%s value=%q: status=%d want=%d origin_calls=%d want=%d read_error=%v", tc.name, tc.value, resp.StatusCode, wantStatus, calls.Load(), wantCalls, readErr)
					}
					if !tc.block && resp.StatusCode == http.StatusOK && string(got) != uri {
						t.Errorf("%s: forwarded URI=%q want unchanged %q", tc.name, got, uri)
					}
				}
				gateway.Close()
				events := logger.Recent(100)
				if len(events) != len(wantEvents) {
					t.Fatalf("request audit count=%d want=%d", len(events), len(wantEvents))
				}
				for _, event := range events {
					block, ok := wantEvents[event.URI]
					if !ok {
						t.Errorf("unexpected audit URI: %+v", event)
						continue
					}
					delete(wantEvents, event.URI)
					if block {
						if event.RuleID != "918070" || event.ScoreOnly || event.Findings != 1 || event.Status != 403 || (event.Action != "deny" && event.Action != "block") {
							t.Errorf("normalized match lost deny rule identity: %+v", event)
						}
					} else if event.RuleID != "" || event.Findings != 0 || event.Score != 0 || event.Status != 200 || event.Action != "pass" {
						t.Errorf("nonmatching path gained detection effects: %+v", event)
					}
				}
				if len(wantEvents) != 0 {
					t.Errorf("missing request audits: %v", wantEvents)
				}
				if bans := rt.Fusion().Bans(); len(bans) != 0 {
					t.Errorf("path transform fixture created IP bans: %+v", bans)
				}
			})
		}
	}
}
