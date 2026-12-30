package site

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"fbiwaf/internal/config"
	"fbiwaf/internal/fusion"
	"fbiwaf/internal/rules"
	"fbiwaf/internal/tx"
)

func rpcRequestRuntime(t *testing.T, rule string) *Runtime {
	t.Helper()
	p := fusion.DefaultPolicy()
	p.EnableSemantic = false
	p.AutoBanTTLSec = 0
	engine := rules.New(rules.Options{})
	engine.Load(map[string]string{"rpc-request.conf": rule})
	if errs := engine.Stats().Errors; len(errs) != 0 {
		t.Fatal(errs)
	}
	rt := New(&config.Config{Mode: "block", Sites: []config.Site{{ID: "rpc-request", Domains: []string{"test.local"}, Upstream: "http://127.0.0.1:1", Fusion: &p}}}, engine, nil)
	t.Cleanup(rt.Close)
	return rt
}

func TestRPCRequestRulesMatchGatewayTransaction(t *testing.T) {
	for _, tc := range []struct {
		name, variable, value string
		headers               map[string]string
		cookies               map[string]string
		body                  string
		https                 bool
	}{
		{name: "canonical_host", variable: "HOST", value: "test.local", headers: map[string]string{"Host": "test.local"}},
		{name: "lowercase_host", variable: "HOST", value: "test.local", headers: map[string]string{"host": "test.local"}},
		{name: "mixedcase_server_name", variable: "SERVER_NAME", value: "test.local", headers: map[string]string{"hOsT": "test.local"}},
		{name: "https_scheme", variable: "REQUEST_SCHEME", value: "https", https: true},
		{name: "http_scheme", variable: "REQUEST_SCHEME", value: "http"},
		{name: "client_port", variable: "REMOTE_PORT", value: "52345"},
		{name: "form_body", variable: "ARGS_POST:message", value: "body marker", headers: map[string]string{"content-type": "application/x-www-form-urlencoded"}, body: "message=body+marker"},
		{name: "json_body", variable: "ARGS:message", value: "body marker", headers: map[string]string{"Content-Type": "application/json"}, body: `{"message":"body marker"}`},
		{name: "raw_body", variable: "REQUEST_BODY", value: "body marker", body: "body marker"},
		{name: "query", variable: "ARGS_GET:message", value: "query marker"},
		{name: "cookie", variable: "REQUEST_COOKIES:session", value: "cookie-marker", headers: map[string]string{"cookie": "session=cookie-marker"}},
		{name: "cookie_map_named", variable: "REQUEST_COOKIES:session", value: "cookie-marker", cookies: map[string]string{"session": "cookie-marker"}},
		{name: "cookie_map_collection", variable: "REQUEST_COOKIES", value: "cookie-marker", cookies: map[string]string{"session": "cookie-marker"}},
		{name: "cookie_map_names", variable: "REQUEST_COOKIES_NAMES", value: "session", cookies: map[string]string{"session": "cookie-marker"}},
		{name: "cookie_map_args", variable: "ARGS_COOKIES:session", value: "cookie-marker", cookies: map[string]string{"session": "cookie-marker"}},
		{name: "cookie_map_empty_value", variable: "REQUEST_COOKIES_NAMES", value: "session", cookies: map[string]string{"session": ""}},
		{name: "cookie_map_quoted_value", variable: "REQUEST_COOKIES", value: "cookie marker,more", cookies: map[string]string{"session": "cookie marker,more"}},
		{name: "cookie_map_quoted_named", variable: "REQUEST_COOKIES:session", value: "cookie marker,more", cookies: map[string]string{"session": "cookie marker,more"}},
		{name: "cookie_map_literal_payload", variable: "REQUEST_COOKIES:session", value: "<script>alert(1)</script>", cookies: map[string]string{"session": "<script>alert(1)</script>"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rule := fmt.Sprintf(`SecRule %s "@streq %s" "id:918001,phase:2,deny,status:403,log,msg:'RPC request fixture',severity:'CRITICAL',setvar:tx.inbound_anomaly_score=+5"`, tc.variable, tc.value)
			rt := rpcRequestRuntime(t, rule)
			h := fusion.HTTPContext{TraceID: "rpc-" + tc.name, SiteID: "rpc-request", ClientIP: "192.0.2.41", ClientPort: "52345", Method: "POST", URI: "/inspect?message=query+marker", Headers: tc.headers, Cookies: tc.cookies, RawBody: []byte(tc.body), IsHTTPS: tc.https}
			// Use the same transaction population and rule engine as gateway traffic,
			// with the transport metadata supplied by net/http at the gateway.
			req := httptest.NewRequest(h.Method, "http://test.local"+h.URI, strings.NewReader(tc.body))
			req.RemoteAddr = "192.0.2.41:52345"
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			for k, v := range tc.cookies {
				req.AddCookie(&http.Cookie{Name: k, Value: v})
			}
			if tc.https {
				req.TLS = &tls.ConnectionState{}
			}
			tr := tx.New()
			if err := tr.Populate(req, h.SiteID, "", nil, 8<<20); err != nil {
				t.Fatal(err)
			}
			rt.engine.Detect(tr, 1, nil)
			rt.engine.Detect(tr, 2, nil)
			if len(tr.Finds) != 1 || tr.Finds[0].RuleID != "918001" {
				t.Fatalf("gateway fixture did not match: %+v", tr.Finds)
			}
			match := rt.MatchRulesFusion(h)
			if len(match.Evidences) != 1 || match.Evidences[0].Extra["rule_id"] != "918001" {
				t.Errorf("MatchRulesFusion lost gateway field %s: %+v", tc.variable, match)
			}
			final := rt.DetectFusion(context.Background(), h)
			if len(final.Evidences) != 1 || final.Evidences[0].Extra["rule_id"] != "918001" || final.Verdict != fusion.Block {
				t.Errorf("DetectFusion lost gateway field %s: %+v", tc.variable, final)
			}
		})
	}
}

func TestRPCRequestCookieHeaderRemainsAuthoritative(t *testing.T) {
	// These deliberately conflicting contexts test the internal reconstruction
	// guard only. The RPC boundary rejects them before reaching either runtime.
	for _, header := range []string{"session=header-marker", ""} {
		h := fusion.HTTPContext{Method: "GET", URI: "/", Headers: map[string]string{"cookie": header}, Cookies: map[string]string{"session": "map-marker", "extra": "map-extra"}}
		req, err := fusionRequest(h)
		if err != nil {
			t.Fatal(err)
		}
		if got := req.Header.Values("Cookie"); !reflect.DeepEqual(got, []string{header}) {
			t.Fatalf("supplied Cookie header changed: %q", got)
		}
		rt := rpcRequestRuntime(t, `SecRule REQUEST_COOKIES "@contains map-" "id:918003,phase:2,deny,status:403,log,msg:'map must not override header',severity:'CRITICAL',setvar:tx.inbound_anomaly_score=+5"`)
		h.SiteID = "rpc-request"
		if match := rt.MatchRulesFusion(h); len(match.Evidences) != 0 {
			t.Errorf("map merged into authoritative header: %+v", match)
		}
		if final := rt.DetectFusion(context.Background(), h); final.Verdict != fusion.Allow || len(final.Evidences) != 0 {
			t.Errorf("map merged into authoritative header: %+v", final)
		}
	}
}

func TestRPCRequestCookieMapPreservesValuesAndOrder(t *testing.T) {
	h := fusion.HTTPContext{Method: "GET", URI: "/", Headers: map[string]string{"X-Test": "kept"}, Cookies: map[string]string{"z": "last", "a": "space, comma", "empty": ""}}
	req, err := fusionRequest(h)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := req.Header.Values("Cookie"), []string{`a="space, comma"`, "empty=", "z=last"}; !reflect.DeepEqual(got, want) {
		t.Errorf("serialized cookies=%q want=%q", got, want)
	}
	parsed := map[string]string{}
	for _, cookie := range req.Cookies() {
		parsed[cookie.Name] = cookie.Value
	}
	if !reflect.DeepEqual(parsed, h.Cookies) {
		t.Errorf("cookie values changed: %q != %q", parsed, h.Cookies)
	}
	if !reflect.DeepEqual(h.Headers, map[string]string{"X-Test": "kept"}) {
		t.Errorf("input headers mutated: %q", h.Headers)
	}
}

func TestRPCRequestRejectsUnserializableCookieMap(t *testing.T) {
	for _, cookies := range []map[string]string{
		{"": "value"}, {"bad name": "value"}, {"session": "a;b"},
		{"session": "a\"b"}, {"session": "a\\b"}, {"session": "a\rb"},
		{"session": "a\nb"}, {"session": "a\x00b"}, {"session": "中文"},
	} {
		h := fusion.HTTPContext{Method: "GET", URI: "/", Cookies: cookies}
		if _, err := fusionRequest(h); err == nil {
			t.Errorf("invalid cookie map accepted: %q", cookies)
		}
	}
}

func TestRPCRequestRulePanicDiscardsPartialFindings(t *testing.T) {
	for _, endpoint := range []string{"MatchRulesFusion", "DetectFusion"} {
		t.Run(endpoint, func(t *testing.T) {
			rt := rpcRequestRuntime(t, "")
			calls := 0
			rt.ruleDetect = func(tr *tx.Transaction, phase int, _ func(string, string) bool) {
				calls++
				tr.AddFinding(tx.Finding{RuleID: "partial", Score: 100, Message: "untrusted partial result"})
				panic("rule failure with sensitive detail")
			}
			h := fusion.HTTPContext{TraceID: "panic", SiteID: "rpc-request", ClientIP: "192.0.2.41", Method: http.MethodGet, URI: "/"}
			var verdict fusion.Verdict
			var evidence []fusion.Evidence
			var diagnostics []string
			if endpoint == "MatchRulesFusion" {
				result := rt.MatchRulesFusion(h)
				verdict, evidence, diagnostics = result.Verdict, result.Evidences, result.Diagnostics
			} else {
				result := rt.DetectFusion(context.Background(), h)
				verdict, evidence, diagnostics = result.Verdict, result.Evidences, result.Diagnostics
			}
			if calls != 1 || verdict != fusion.Allow || len(evidence) != 0 || len(diagnostics) != 1 || diagnostics[0] != "rule_engine_error: string" {
				t.Fatalf("panic was not isolated: calls=%d verdict=%v evidence=%+v diagnostics=%v", calls, verdict, evidence, diagnostics)
			}
			if alerts := rt.Fusion().Alerts(); len(alerts) != 0 {
				t.Fatalf("partial findings produced alerts: %+v", alerts)
			}
		})
	}
}

func TestRPCRequestAbsoluteFormHostMatchesReadRequest(t *testing.T) {
	for _, headerHost := range []string{"benign.test", ""} {
		t.Run("header_"+headerHost, func(t *testing.T) {
			wire := "GET http://blocked.test/inspect HTTP/1.1\r\n"
			headers := map[string]string{}
			if headerHost != "" {
				wire += "Host: " + headerHost + "\r\n"
				headers["Host"] = headerHost
			}
			gateway, err := http.ReadRequest(bufio.NewReader(strings.NewReader(wire + "\r\n")))
			if err != nil {
				t.Fatal(err)
			}
			defer gateway.Body.Close()
			if gateway.Host != "blocked.test" {
				t.Fatalf("ReadRequest authority: %q", gateway.Host)
			}
			h := fusion.HTTPContext{TraceID: "absolute-host", SiteID: "rpc-request", ClientIP: "192.0.2.41", Method: "GET", URI: "http://blocked.test/inspect", Headers: headers}
			restored, err := fusionRequest(h)
			if err != nil {
				t.Fatal(err)
			}
			if restored.Host != gateway.Host {
				t.Errorf("RPC Host=%q, ReadRequest Host=%q", restored.Host, gateway.Host)
			}
			rt := rpcRequestRuntime(t, `SecRule HOST "@streq blocked.test" "id:918002,phase:2,deny,status:403,log,msg:'absolute host',severity:'CRITICAL',setvar:tx.inbound_anomaly_score=+5"`)
			if match := rt.MatchRulesFusion(h); len(match.Evidences) != 1 || match.Evidences[0].Extra["rule_id"] != "918002" {
				t.Errorf("absolute authority rule lost: %+v", match)
			}
			if final := rt.DetectFusion(context.Background(), h); final.Verdict != fusion.Block || len(final.Evidences) != 1 || final.Evidences[0].Extra["rule_id"] != "918002" {
				t.Errorf("absolute authority detection lost: %+v", final)
			}
		})
	}
}
