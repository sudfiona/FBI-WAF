package rpc

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"fbiwaf/internal/config"
	"fbiwaf/internal/fusion"
	wafpb "fbiwaf/internal/pb"
	"fbiwaf/internal/site"
	"google.golang.org/grpc"
)

func hotlinkWireClient(t *testing.T, change func(*config.Config, *fusion.Policy)) (*site.Runtime, *grpc.ClientConn) {
	t.Helper()
	rt, conn := eventWireClient(t, false)
	cfg := *rt.Config()
	cfg.Sites = append(cfg.Sites[:0:0], cfg.Sites...)
	cfg.Sites[0].Hotlink = config.Hotlink{
		Enabled: true, PathGlobs: []string{"/assets/*.png", "/private/logo.png"},
		AllowedOrigins: []string{"https://cdn.example.test", "http://static.example.test:80", "https://media.example.test:8443"},
	}
	p := rt.Fusion().Policy("site-a")
	p.EnableSemantic = false
	// Preserve the default TTL: hotlink rejection must suppress bans itself.
	if p.AutoBanTTLSec != 300 {
		t.Fatalf("fixture default auto-ban TTL=%d, want 300", p.AutoBanTTLSec)
	}
	if change != nil {
		change(&cfg, &p)
	}
	cfg.Sites[0].Fusion = &p
	if err := rt.ReloadChecked(&cfg); err != nil {
		t.Fatal(err)
	}
	return rt, conn
}

func assertHotlinkWireResult(t *testing.T, rt *site.Runtime, h *wafpb.HTTPContext, out *wafpb.FinalVerdict, want wafpb.Verdict) {
	t.Helper()
	if out == nil || out.TraceId != h.TraceId || out.SiteId != h.SiteId || out.Verdict != want {
		t.Fatalf("hotlink result=%v, want trace=%s site=%s verdict=%v", out, h.TraceId, h.SiteId, want)
	}
	if out.BlockTtlSec != 0 || len(rt.Fusion().Bans()) != 0 {
		t.Fatalf("hotlink created IP ban effects: ttl=%d bans=%+v", out.BlockTtlSec, rt.Fusion().Bans())
	}
	if got := rt.Fusion().Policy("site-a").AutoBanTTLSec; got != 300 {
		t.Fatalf("request suppression mutated stored auto-ban TTL: got %d want 300", got)
	}
	alerts := rt.Fusion().Alerts()
	if want == wafpb.Verdict_VERDICT_ALLOW {
		if len(out.Evidences) != 0 || len(alerts) != 0 {
			t.Fatalf("allowed hotlink request produced evidence/alerts: result=%v alerts=%+v", out, alerts)
		}
		return
	}
	if len(out.Evidences) != 1 || out.Evidences[0].Source != wafpb.ModuleSource_MODULE_CMS_HARDEN || out.Evidences[0].AttackType != "hotlink" {
		t.Fatalf("hotlink lost CMS evidence identity: %v", out)
	}
	if len(alerts) != 1 || alerts[0].TraceID != h.TraceId || alerts[0].SiteID != h.SiteId || alerts[0].Verdict != fusion.Verdict(want) || len(alerts[0].Evidences) != 1 || alerts[0].Evidences[0].AttackType != "hotlink" || alerts[0].Evidences[0].Source != fusion.ModuleCMSHarden {
		t.Fatalf("hotlink alert was not isolated to this request: %+v", alerts)
	}
	// Include the whole response and retained alert, not only PayloadSnippet.
	for _, value := range []any{out, alerts} {
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{"referer-query-secret", "referer-user-secret", "referer-password-secret", "referer-path-secret"} {
			if strings.Contains(string(encoded), secret) {
				t.Fatalf("hotlink response/alert exposed Referer secret %q: %s", secret, encoded)
			}
		}
	}
}

func TestHTTPHotlinkContextWire(t *testing.T) {
	// Every row gets its own real localhost mTLS server, runtime, and trace.
	// HTTPContext.Headers is a map, so duplicate Referer lines belong to the
	// native HTTP tests; no synthetic protobuf wire representation is needed.
	for _, tc := range []struct {
		name, method, uri, rawPath, referer string
		block, absent                       bool
	}{
		{name: "foreign-origin", referer: "https://outside.example.test/referer-path-secret?token=referer-query-secret", block: true},
		{name: "head-is-protected", method: "HEAD", referer: "https://outside.example.test/", block: true},
		{name: "post-out-of-scope", method: "POST", referer: "https://outside.example.test/"},
		{name: "options-out-of-scope", method: "OPTIONS", referer: "https://outside.example.test/"},
		{name: "allowed-origin", referer: "https://cdn.example.test/page?token=referer-query-secret"},
		{name: "uppercase-domain", referer: "https://CDN.EXAMPLE.TEST/page"},
		{name: "https-default-port", referer: "https://cdn.example.test:443/page"},
		{name: "http-default-port-implicit", referer: "http://static.example.test/page"},
		{name: "http-default-port-explicit", referer: "http://static.example.test:80/page"},
		{name: "explicit-nondefault-port", referer: "https://media.example.test:8443/page"},
		{name: "wrong-scheme", referer: "http://cdn.example.test/page", block: true},
		{name: "wrong-port", referer: "https://cdn.example.test:8443/page", block: true},
		{name: "missing-required-port", referer: "https://media.example.test/page", block: true},
		{name: "subdomain-is-not-allowed", referer: "https://sub.cdn.example.test/", block: true},
		{name: "hostname-suffix-is-not-allowed", referer: "https://cdn.example.test.outside.test/", block: true},
		{name: "host-is-not-implicit-allowlist", referer: "https://a.local/", block: true},
		{name: "empty-referer-denied", block: true},
		{name: "missing-referer-denied", absent: true, block: true},
		{name: "relative-referer", referer: "/page", block: true},
		{name: "scheme-relative-referer", referer: "//cdn.example.test/page", block: true},
		{name: "unsupported-scheme", referer: "ftp://cdn.example.test/page", block: true},
		{name: "credentials-rejected-and-redacted", referer: "https://referer-user-secret:referer-password-secret@cdn.example.test/referer-path-secret?token=referer-query-secret", block: true},
		{name: "fragment-rejected", referer: "https://cdn.example.test/page#referer-query-secret", block: true},
		{name: "whitespace-rejected", referer: " https://cdn.example.test/page", block: true},
		{name: "embedded-whitespace-rejected", referer: "https://cdn.example.test/a b", block: true},
		{name: "invalid-port", referer: "https://cdn.example.test:65536/page", block: true},
		{name: "backslash-authority-rejected", referer: "https://cdn.example.test\\outside.test/page", block: true},
		{name: "invalid-percent-escape", referer: "https://cdn.example.test/%zz", block: true},
		{name: "comma-joined-origins-rejected", referer: "https://cdn.example.test/, https://outside.example.test/", block: true},
		{name: "referer-size-limit", referer: "https://cdn.example.test/" + strings.Repeat("p", 8192), block: true},
		{name: "request-query-excluded", uri: "/assets/logo.png?download=1", referer: "https://outside.example.test/", block: true},
		{name: "query-does-not-create-path-match", uri: "/public/file?next=/assets/logo.png", referer: "https://outside.example.test/"},
		{name: "wildcard-does-not-cross-slash", uri: "/assets/nested/logo.png", referer: "https://outside.example.test/"},
		{name: "path-case-preserved", uri: "/ASSETS/logo.png", referer: "https://outside.example.test/"},
		{name: "path-not-cleaned", uri: "/assets/../logo.png", referer: "https://outside.example.test/"},
		{name: "single-path-decoding", uri: "/private/%6cogo.png", referer: "https://outside.example.test/", block: true},
		{name: "no-second-path-decoding", uri: "/private/%256cogo.png", referer: "https://outside.example.test/"},
		{name: "encoded-slash-is-path-separator", uri: "/assets/nested%2flogo.png", referer: "https://outside.example.test/"},
		{name: "double-encoded-slash-is-literal", uri: "/assets/nested%252flogo.png", referer: "https://outside.example.test/", block: true},
		{name: "raw-path-cannot-hide-uri-scope", uri: "/private/logo.png", rawPath: "/public/file", referer: "https://outside.example.test/", block: true},
		{name: "raw-path-does-not-create-uri-scope", uri: "/public/file", rawPath: "/private/logo.png", referer: "https://outside.example.test/"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt, conn := hotlinkWireClient(t, nil)
			method, uri := tc.method, tc.uri
			if method == "" {
				method = "GET"
			}
			if uri == "" {
				uri = "/assets/logo.png"
			}
			h := &wafpb.HTTPContext{SiteId: "site-a", TraceId: "hotlink-wire-" + tc.name, ClientIp: "192.0.2.94", Method: method, Uri: uri, RawPath: tc.rawPath, IsHttps: true, Headers: map[string]string{"Host": "a.local"}}
			if !tc.absent {
				h.Headers["rEfErEr"] = tc.referer
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			matched, err := wafpb.NewRuleEngineServiceClient(conn).MatchRules(ctx, h)
			if err != nil || matched == nil || matched.TraceId != h.TraceId || matched.Verdict != wafpb.Verdict_VERDICT_ALLOW || len(matched.Evidences) != 0 {
				t.Fatalf("rules-only RPC included hotlink policy: result=%v err=%v", matched, err)
			}
			assertNoEventEffects(t, rt)
			out, err := wafpb.NewWafSchedulerServiceClient(conn).DetectHTTP(ctx, h)
			if err != nil {
				t.Fatal(err)
			}
			want := wafpb.Verdict_VERDICT_ALLOW
			if tc.block {
				want = wafpb.Verdict_VERDICT_BLOCK
			}
			assertHotlinkWireResult(t, rt, h, out, want)
			if tc.block {
				// A valid request from the same IP must still pass after rejection.
				h.TraceId += "-retry"
				h.Headers["rEfErEr"] = "https://cdn.example.test/page"
				retry, err := wafpb.NewWafSchedulerServiceClient(conn).DetectHTTP(ctx, h)
				if err != nil || retry == nil || retry.Verdict != wafpb.Verdict_VERDICT_ALLOW || len(retry.Evidences) != 0 || len(rt.Fusion().Bans()) != 0 {
					t.Fatalf("hotlink rejection blocked later valid same-IP request: result=%v err=%v bans=%+v", retry, err, rt.Fusion().Bans())
				}
			}
		})
	}
}

func TestHTTPHotlinkContextWirePolicyModes(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*config.Config, *fusion.Policy)
		mirror bool
		want   wafpb.Verdict
	}{
		{"block", nil, false, wafpb.Verdict_VERDICT_BLOCK},
		{"site-monitor", func(c *config.Config, _ *fusion.Policy) { c.Sites[0].Mode = config.ModeMonitor }, false, wafpb.Verdict_VERDICT_OBSERVE},
		{"global-monitor-inherited", func(c *config.Config, _ *fusion.Policy) { c.Mode, c.Sites[0].Mode = config.ModeMonitor, "" }, false, wafpb.Verdict_VERDICT_OBSERVE},
		{"observe-only", func(_ *config.Config, p *fusion.Policy) { p.ObserveOnly = true }, false, wafpb.Verdict_VERDICT_OBSERVE},
		{"audit-only", func(c *config.Config, _ *fusion.Policy) { c.Rules.AuditOnly = true }, false, wafpb.Verdict_VERDICT_OBSERVE},
		{"site-mirror", func(c *config.Config, _ *fusion.Policy) { c.Sites[0].RunMode = "mirror" }, false, wafpb.Verdict_VERDICT_OBSERVE},
		{"request-mirror", nil, true, wafpb.Verdict_VERDICT_OBSERVE},
		{"cms-disabled", func(_ *config.Config, p *fusion.Policy) { p.EnableCMSHarden = false }, false, wafpb.Verdict_VERDICT_ALLOW},
		{"hotlink-disabled", func(c *config.Config, _ *fusion.Policy) { c.Sites[0].Hotlink.Enabled = false }, false, wafpb.Verdict_VERDICT_ALLOW},
		{"site-off", func(c *config.Config, _ *fusion.Policy) { c.Sites[0].Mode = config.ModeOff }, false, wafpb.Verdict_VERDICT_ALLOW},
		{"global-off-inherited", func(c *config.Config, _ *fusion.Policy) { c.Mode, c.Sites[0].Mode = config.ModeOff, "" }, false, wafpb.Verdict_VERDICT_ALLOW},
		{"missing-referer-allowed", func(c *config.Config, _ *fusion.Policy) { c.Sites[0].Hotlink.AllowEmptyReferer = true }, false, wafpb.Verdict_VERDICT_ALLOW},
		{"empty-referer-allowed", func(c *config.Config, _ *fusion.Policy) { c.Sites[0].Hotlink.AllowEmptyReferer = true }, false, wafpb.Verdict_VERDICT_ALLOW},
		{"allow-empty-still-rejects-foreign", func(c *config.Config, _ *fusion.Policy) { c.Sites[0].Hotlink.AllowEmptyReferer = true }, false, wafpb.Verdict_VERDICT_BLOCK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt, conn := hotlinkWireClient(t, tc.change)
			h := &wafpb.HTTPContext{SiteId: "site-a", TraceId: "hotlink-mode-" + tc.name, ClientIp: "192.0.2.95", Method: "GET", Uri: "/assets/logo.png", IsMirrorTraffic: tc.mirror, Headers: map[string]string{"Referer": "https://outside.example.test/referer-path-secret?token=referer-query-secret"}}
			if tc.name == "missing-referer-allowed" {
				h.Headers = nil
			}
			if tc.name == "empty-referer-allowed" {
				h.Headers["Referer"] = ""
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			out, err := wafpb.NewWafSchedulerServiceClient(conn).DetectHTTP(ctx, h)
			if err != nil {
				t.Fatal(err)
			}
			assertHotlinkWireResult(t, rt, h, out, tc.want)
		})
	}
}
