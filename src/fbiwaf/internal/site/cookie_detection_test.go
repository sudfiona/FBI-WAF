package site

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
	"fbiwaf/internal/fusion"
	"fbiwaf/internal/rules"
)

// Exercise the real HTTP gateway as well as both internal detection entries.
// Cookie syntax must have the same meaning in named and collection variables.
func TestCookieDetectionGatewayAndRPC(t *testing.T) {
	for _, tc := range []struct {
		name, value string
		headers     []string
		cookies     map[string]string
		block       bool
	}{
		{name: "quoted_value", value: "cookie marker,more", headers: []string{`session="cookie marker,more"`}, cookies: map[string]string{"session": "cookie marker,more"}, block: true},
		{name: "second_duplicate", value: "blocked-marker", headers: []string{"session=normal; session=blocked-marker"}, block: true},
		{name: "second_header", value: "blocked-marker", headers: []string{"session=normal", "session=blocked-marker"}, block: true},
		{name: "empty_value", value: "", headers: []string{"session="}, cookies: map[string]string{"session": ""}, block: true},
		{name: "missing_name", value: "", headers: []string{"other=normal"}},
		{name: "different_case_name", value: "blocked-marker", headers: []string{"SESSION=blocked-marker"}, block: true},
		{name: "literal_percent", value: "blocked-marker", headers: []string{"session=%62locked-marker"}},
		{name: "literal_plus", value: "cookie marker", headers: []string{"session=cookie+marker"}},
		{name: "invalid_quote", value: `bad"value`, headers: []string{`session=bad"value`}},
	} {
		for _, fused := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/fusion_%t", tc.name, fused), func(t *testing.T) {
				var calls atomic.Int32
				origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					if !slices.Equal(r.Header.Values("Cookie"), tc.headers) {
						t.Error("forwarded Cookie headers changed")
					}
					_, _ = io.WriteString(w, "origin-ok")
				}))
				t.Cleanup(origin.Close)
				logger, err := audit.New(t.TempDir(), 1, 100, false)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = logger.Close() })
				engine := rules.New(rules.Options{})
				// JSON-like backslash escaping is not a SecRule operator escape.
				// @rx lets the malformed quote fixture test parser rejection without
				// needing a literal quote in a double-quoted SecRule field.
				op := "@streq " + tc.value
				if tc.name == "invalid_quote" {
					op = "@rx ^bad.value$"
				}
				engine.Load(map[string]string{"cookie.conf": fmt.Sprintf(`SecRule REQUEST_COOKIES:session "%s" "id:918020,phase:2,deny,status:403,log,msg:'cookie fixture',severity:'CRITICAL',setvar:tx.inbound_anomaly_score=+5"`, op)})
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
				rt := New(&config.Config{Mode: "block", Sites: []config.Site{{ID: "cookie", Domains: []string{"*"}, Upstream: origin.URL, Fusion: policy}}}, engine, logger)
				t.Cleanup(rt.Close)
				gateway := httptest.NewServer(rt)
				t.Cleanup(gateway.Close)
				client := gateway.Client()
				client.Timeout = 5 * time.Second
				req, err := http.NewRequest(http.MethodGet, gateway.URL+"/inspect", nil)
				if err != nil {
					t.Fatal(err)
				}
				for _, h := range tc.headers {
					req.Header.Add("Cookie", h)
				}
				resp, err := client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				body, readErr := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				gateway.Close()
				wantStatus, wantCalls := http.StatusOK, int32(1)
				if tc.block {
					wantStatus, wantCalls = http.StatusForbidden, 0
				}
				if readErr != nil || resp.StatusCode != wantStatus || calls.Load() != wantCalls {
					t.Errorf("gateway status=%d want=%d origin_calls=%d want=%d read_error=%v", resp.StatusCode, wantStatus, calls.Load(), wantCalls, readErr)
				}
				if !tc.block && string(body) != "origin-ok" {
					t.Error("allowed request did not receive original response")
				}
				if !fused {
					return
				}
				beforeRPC := calls.Load()
				contexts := []fusion.HTTPContext{{TraceID: "cookie-header-" + tc.name, SiteID: "cookie", ClientIP: "192.0.2.20", Method: "GET", URI: "/inspect", Headers: map[string]string{"Cookie": strings.Join(tc.headers, "; ")}}}
				if tc.cookies != nil {
					contexts = append(contexts, fusion.HTTPContext{TraceID: "cookie-map-" + tc.name, SiteID: "cookie", ClientIP: "192.0.2.20", Method: "GET", URI: "/inspect", Cookies: tc.cookies})
				}
				for _, h := range contexts {
					match := rt.MatchRulesFusion(h)
					final := rt.DetectFusion(context.Background(), h)
					if (len(match.Evidences) > 0) != tc.block || (final.Verdict == fusion.Block) != tc.block {
						t.Errorf("RPC mismatch: trace=%s evidence_count=%d verdict=%v want_block=%t", h.TraceID, len(match.Evidences), final.Verdict, tc.block)
					}
				}
				if calls.Load() != beforeRPC {
					t.Error("internal detection unexpectedly contacted origin")
				}
			})
		}
	}
}
