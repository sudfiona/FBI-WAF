package fusion

import (
	"context"
	"strings"
	"testing"
)

func parameterPolicy() Policy {
	p := DefaultPolicy()
	p.ParameterWhitelist = []ParameterWhitelistEntry{{Path: "/search", Method: "GET", Parameters: map[string]string{"q": "safe text", "page": "1"}}}
	return p
}

func parameterContext() HTTPContext {
	return HTTPContext{TraceID: "t-1", SiteID: "s-1", Method: "GET", URI: "/search?q=safe+text&page=1", RawPath: "/search"}
}

func TestParameterWhitelistRequiresCompleteUnambiguousQuery(t *testing.T) {
	tests := []struct {
		name  string
		edit  func(*HTTPContext)
		allow bool
	}{
		{"exact", func(c *HTTPContext) {}, true},
		{"reordered encoded", func(c *HTTPContext) { c.URI = "/search?page=1&q=safe%20text" }, true},
		{"zero content length", func(c *HTTPContext) { c.Headers = map[string]string{"content-length": "0"} }, true},
		{"extra attack parameter", func(c *HTTPContext) { c.URI += "&attack=UNION+SELECT+password" }, false},
		{"missing key", func(c *HTTPContext) { c.URI = "/search?q=safe+text" }, false},
		{"wrong value", func(c *HTTPContext) { c.URI = "/search?q=UNION+SELECT&page=1" }, false},
		{"duplicate key", func(c *HTTPContext) { c.URI += "&q=UNION+SELECT" }, false},
		{"identical duplicate", func(c *HTTPContext) { c.URI += "&page=1" }, false},
		{"encoded duplicate", func(c *HTTPContext) { c.URI += "&%70age=1" }, false},
		{"malformed escape", func(c *HTTPContext) { c.URI += "&bad=%zz" }, false},
		{"semicolon parse error", func(c *HTTPContext) { c.URI += "&bad=x;y" }, false},
		{"body", func(c *HTTPContext) { c.RawBody = []byte("attack=UNION SELECT") }, false},
		{"truncated", func(c *HTTPContext) { c.BodyTruncated = true }, false},
		{"missing body framing", func(c *HTTPContext) { c.Headers = map[string]string{"Content-Length": "1"} }, false},
		{"chunked framing", func(c *HTTPContext) { c.Headers = map[string]string{"transfer-encoding": "chunked"} }, false},
		{"wrong method", func(c *HTTPContext) { c.Method = "POST" }, false},
		{"method case", func(c *HTTPContext) { c.Method = "get" }, false},
		{"wrong path", func(c *HTTPContext) { c.URI = "/search/child?q=safe+text&page=1"; c.RawPath = "/search/child" }, false},
		{"path mismatch", func(c *HTTPContext) { c.RawPath = "/other" }, false},
		{"missing raw path", func(c *HTTPContext) { c.RawPath = "" }, false},
		{"encoded path", func(c *HTTPContext) { c.URI = "/%73earch?q=safe+text&page=1" }, false},
		{"dot segment", func(c *HTTPContext) { c.URI = "/other/../search?q=safe+text&page=1" }, false},
		{"absolute URI", func(c *HTTPContext) { c.URI = "https://example.test" + c.URI }, false},
		{"fragment", func(c *HTTPContext) { c.URI += "#ignored" }, false},
		{"decoded params cannot fill missing query", func(c *HTTPContext) {
			c.URI = "/search"
			c.DecodedParams = map[string]string{"q": "safe text", "page": "1"}
		}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := parameterContext()
			tc.edit(&c)
			got := Merge(c, parameterPolicy(), []Result{result(ModuleSemanticEngine, 1, RiskCritical)})
			if (got.Verdict == Allow) != tc.allow || (tc.allow && got.BlockReason != "whitelist matched") || (!tc.allow && got.Verdict != Block) {
				t.Fatalf("allow=%v got=%+v", tc.allow, got)
			}
		})
	}
	ctx := parameterContext()
	ctx.Method = "HEAD"
	p := parameterPolicy()
	p.ParameterWhitelist[0].Method = "HEAD"
	if !whitelist(ctx, p) {
		t.Fatal("exact HEAD query not whitelisted")
	}
}

func TestParameterWhitelistValidationAndClone(t *testing.T) {
	if err := parameterPolicy().Validate(); err != nil {
		t.Fatal(err)
	}
	checks := []func(*Policy){
		func(p *Policy) { p.ParameterWhitelist = make([]ParameterWhitelistEntry, 1001) },
		func(p *Policy) { p.ParameterWhitelist[0].Method = "POST" },
		func(p *Policy) { p.ParameterWhitelist[0].Parameters = nil },
		func(p *Policy) {
			for i := 0; i < 33; i++ {
				p.ParameterWhitelist[0].Parameters[strings.Repeat("x", i+1)] = "value"
			}
		},
		func(p *Policy) { p.ParameterWhitelist[0].Parameters[""] = "value" },
		func(p *Policy) { p.ParameterWhitelist[0].Parameters[strings.Repeat("k", 257)] = "value" },
		func(p *Policy) { p.ParameterWhitelist[0].Parameters["q"] = strings.Repeat("v", 2049) },
		func(p *Policy) { p.ParameterWhitelist[0].Parameters["q"] = "line\nbreak" },
		func(p *Policy) { p.ParameterWhitelist[0].Parameters["q\x7f"] = "value" },
		func(p *Policy) { p.ParameterWhitelist[0].Path = "/" + strings.Repeat("p", 2048) },
		func(p *Policy) { p.ParameterWhitelist[0].Path = "/search?ignored" },
		func(p *Policy) { p.ParameterWhitelist[0].Path = "/search\t" },
		func(p *Policy) { p.ParameterWhitelist[0].Path = "/%73earch" },
		func(p *Policy) { p.ParameterWhitelist[0].Path = "/other/../search" },
	}
	for i, edit := range checks {
		p := parameterPolicy()
		edit(&p)
		if err := p.Validate(); err == nil {
			t.Fatalf("invalid policy %d accepted", i)
		}
	}
	p := parameterPolicy()
	cloned := p.Clone()
	cloned.ParameterWhitelist[0].Path = "/other"
	cloned.ParameterWhitelist[0].Parameters["q"] = "changed"
	if p.ParameterWhitelist[0].Path != "/search" || p.ParameterWhitelist[0].Parameters["q"] != "safe text" {
		t.Fatal("clone aliases parameter entries/maps")
	}
}

func TestParameterWhitelistPreservesLegacyWhitelistSemantics(t *testing.T) {
	ctx := parameterContext()
	ctx.Method = "POST"
	ctx.RawBody = []byte("legacy path/IP exceptions remain explicit whole-request exceptions")
	ctx.URI += "&attack=UNION+SELECT"
	p := parameterPolicy()
	p.SiteWhitelistPath = []string{"/search"}
	if !whitelist(ctx, p) {
		t.Fatal("legacy exact path exception changed")
	}
	p.SiteWhitelistPath = nil
	p.GlobalWhitelistIP = []string{"192.0.2.0/24"}
	ctx.ClientIP = "192.0.2.5"
	if !whitelist(ctx, p) {
		t.Fatal("legacy network exception changed")
	}
}

func TestParameterWhitelistSiteIsolationAndDurableSnapshot(t *testing.T) {
	dir := t.TempDir()
	c := durableCenter(t, dir)
	p := parameterPolicy()
	if err := c.SetPolicy("s-1", p); err != nil {
		t.Fatal(err)
	}
	p.ParameterWhitelist[0].Parameters["q"] = "mutated"
	ctx := parameterContext()
	evidence := []Result{result(ModuleSemanticEngine, 1, RiskCritical)}
	if got := c.Detect(context.Background(), ctx, evidence); got.Verdict != Allow {
		t.Fatal(got)
	}
	ctx.SiteID = "other"
	if got := c.Detect(context.Background(), ctx, evidence); got.Verdict != Block {
		t.Fatalf("cross-site allow: %+v", got)
	}
	c.Close()
	restarted := durableCenter(t, dir)
	ctx.SiteID = "s-1"
	if got := restarted.Detect(context.Background(), ctx, evidence); got.Verdict != Allow || got.BlockReason != "whitelist matched" {
		t.Fatalf("durable policy lost: %+v", got)
	}
	copy := restarted.Policy("s-1")
	copy.ParameterWhitelist[0].Parameters["q"] = "changed"
	if restarted.Policy("s-1").ParameterWhitelist[0].Parameters["q"] != "safe text" {
		t.Fatal("policy accessor aliases map")
	}
}
