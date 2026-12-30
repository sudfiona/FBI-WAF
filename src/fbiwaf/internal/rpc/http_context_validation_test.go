package rpc

import (
	"context"
	"strings"
	"testing"
	"time"

	wafpb "fbiwaf/internal/pb"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestHTTPContextRejectsAmbiguousHeadersAndUnboundedFields(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*wafpb.HTTPContext)
	}{
		{"cookie-name", func(h *wafpb.HTTPContext) { h.Cookies = map[string]string{strings.Repeat("k", 1025): "v"} }},
		{"cookie-value", func(h *wafpb.HTTPContext) { h.Cookies = map[string]string{"k": strings.Repeat("v", (16<<10)+1)} }},
		{"header-name", func(h *wafpb.HTTPContext) { h.Headers = map[string]string{"bad header": "v"} }},
		{"header-empty-name", func(h *wafpb.HTTPContext) { h.Headers = map[string]string{"": "v"} }},
		{"header-nonascii-name", func(h *wafpb.HTTPContext) { h.Headers = map[string]string{"X-测试": "v"} }},
		{"header-newline", func(h *wafpb.HTTPContext) { h.Headers = map[string]string{"X-Input": "a\r\nb"} }},
		{"header-nul", func(h *wafpb.HTTPContext) { h.Headers = map[string]string{"X-Input": "a\x00b"} }},
		{"header-delete", func(h *wafpb.HTTPContext) { h.Headers = map[string]string{"X-Input": "a\x7fb"} }},
		{"header-case-collision", func(h *wafpb.HTTPContext) { h.Headers = map[string]string{"Host": "one.test", "host": "two.test"} }},
		{"trace", func(h *wafpb.HTTPContext) { h.TraceId = strings.Repeat("t", 129) }},
		{"user-agent", func(h *wafpb.HTTPContext) { h.UserAgent = strings.Repeat("u", (16<<10)+1) }},
		{"session-id", func(h *wafpb.HTTPContext) { h.Session = &wafpb.SessionContext{SessionId: strings.Repeat("s", 1025)} }},
		{"fingerprint", func(h *wafpb.HTTPContext) { h.Session = &wafpb.SessionContext{Fingerprint: strings.Repeat("f", 1025)} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &wafpb.HTTPContext{SiteId: "site-a", Method: "GET", Uri: "/"}
			tc.change(h)
			if err := validateHTTP(h); status.Code(err) != codes.InvalidArgument {
				t.Fatalf("invalid context accepted: %v", err)
			}
		})
	}
}

func TestHTTPContextFieldBoundaryPreservesValues(t *testing.T) {
	h := &wafpb.HTTPContext{TraceId: strings.Repeat("t", 128), UserAgent: strings.Repeat("u", 16<<10), Headers: map[string]string{"host": "example.test", "X-Text": "中文\tvalue"}, Cookies: map[string]string{strings.Repeat("k", 1024): strings.Repeat("v", 16<<10)}, Session: &wafpb.SessionContext{SessionId: strings.Repeat("s", 1024), Fingerprint: strings.Repeat("f", 1024)}}
	if err := validateHTTP(h); err != nil {
		t.Fatal(err)
	}
	if h.Headers["host"] != "example.test" || h.Headers["X-Text"] != "中文\tvalue" {
		t.Fatal("validation unexpectedly rewrote request values")
	}
}

func TestHTTPContextWireValidationHasNoEffects(t *testing.T) {
	rt, conn := eventWireClient(t, false)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, call := range []struct {
		name string
		run  func(*wafpb.HTTPContext) error
	}{
		{"detect", func(h *wafpb.HTTPContext) error {
			_, err := wafpb.NewWafSchedulerServiceClient(conn).DetectHTTP(ctx, h)
			return err
		}},
		{"predict", func(h *wafpb.HTTPContext) error {
			_, err := wafpb.NewSemanticEngineServiceClient(conn).Predict(ctx, h)
			return err
		}},
		{"rules", func(h *wafpb.HTTPContext) error {
			_, err := wafpb.NewRuleEngineServiceClient(conn).MatchRules(ctx, h)
			return err
		}},
	} {
		t.Run(call.name, func(t *testing.T) {
			h := &wafpb.HTTPContext{SiteId: "site-a", Method: "GET", Uri: "/", Headers: map[string]string{"Host": "one.test", "host": "two.test"}}
			if err := call.run(h); status.Code(err) != codes.InvalidArgument {
				t.Fatalf("ambiguous headers accepted over wire: %v", err)
			}
			assertNoEventEffects(t, rt)
		})
	}
}
