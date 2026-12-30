package rpc

import (
	"context"
	"sync"
	"testing"
	"time"

	"fbiwaf/internal/config"
	wafpb "fbiwaf/internal/pb"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// A trusted, allowlisted certificate authenticates a site identity; it does not
// create that site in the live configuration.
func TestDetectionSiteScopeWire(t *testing.T) {
	rt, conn := eventWireClient(t, true)
	original := *rt.Config()
	removed := original
	removed.Sites = append([]config.Site(nil), original.Sites[:1]...)
	if err := rt.ReloadChecked(&removed); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	h := &wafpb.HTTPContext{SiteId: "site-b", TraceId: "site-scope", ClientIp: "192.0.2.71", Method: "GET", Uri: "/?q=union+select", RawPath: "/", DecodedParams: map[string]string{"q": "union select password from users"}}
	calls := []struct {
		name string
		run  func() error
	}{
		{"detect", func() error { _, err := wafpb.NewWafSchedulerServiceClient(conn).DetectHTTP(ctx, h); return err }},
		{"predict", func() error { _, err := wafpb.NewSemanticEngineServiceClient(conn).Predict(ctx, h); return err }},
		{"rules", func() error { _, err := wafpb.NewRuleEngineServiceClient(conn).MatchRules(ctx, h); return err }},
		{"response", func() error {
			_, err := wafpb.NewResponseScanServiceClient(conn).ScanResponse(ctx, &wafpb.HTTPResponseContext{SiteId: "site-b", TraceId: "scope-response", Body: []byte("13812345678"), EnableMaskSensitive: true})
			return err
		}},
	}
	for _, call := range calls {
		t.Run(call.name+"/unknown", func(t *testing.T) {
			if err := call.run(); status.Code(err) != codes.NotFound {
				t.Errorf("allowed certificate for unconfigured site: got %v, want NotFound", err)
			}
			assertNoEventEffects(t, rt)
		})
	}
	// Membership checks must consume a fresh, concurrency-safe live snapshot,
	// not a startup cache, and must not block unrelated configuration reloads.
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			cfg := removed
			cfg.Mode = config.Mode("monitor")
			if i%2 == 0 {
				cfg.Mode = config.Mode("block")
			}
			if err := rt.ReloadChecked(&cfg); err != nil {
				t.Errorf("reload: %v", err)
				return
			}
		}
	}()
	for i := 0; i < 10; i++ {
		for _, call := range calls {
			if err := call.run(); status.Code(err) != codes.NotFound {
				t.Errorf("concurrent %s: %v", call.name, err)
			}
		}
	}
	wg.Wait()
	assertNoEventEffects(t, rt)
	if err := rt.ReloadChecked(&original); err != nil {
		t.Fatal(err)
	}
	// The same wire identity becomes usable only after the site is configured.
	h.Uri, h.DecodedParams = "/", nil
	for _, call := range calls {
		t.Run(call.name+"/configured", func(t *testing.T) {
			if err := call.run(); err != nil {
				t.Fatalf("configured site rejected: %v", err)
			}
		})
	}
	predicted, err := wafpb.NewSemanticEngineServiceClient(conn).Predict(ctx, h)
	if err != nil || predicted.GetTraceId() != h.TraceId || predicted.GetSource() != wafpb.ModuleSource_MODULE_SEMANTIC_ENGINE {
		t.Fatalf("configured semantic result: out=%+v err=%v", predicted, err)
	}
	matched, err := wafpb.NewRuleEngineServiceClient(conn).MatchRules(ctx, h)
	if err != nil || matched.GetTraceId() != h.TraceId || matched.GetSource() != wafpb.ModuleSource_MODULE_RULE_ENGINE {
		t.Fatalf("configured rule result: out=%+v err=%v", matched, err)
	}
	out, err := wafpb.NewResponseScanServiceClient(conn).ScanResponse(ctx, &wafpb.HTTPResponseContext{SiteId: "site-b", TraceId: "scope-mask", Body: []byte("13812345678"), EnableMaskSensitive: true})
	if err != nil || out.GetTraceId() != "scope-mask" || string(out.GetMaskedBody()) != "138****5678" || len(out.GetEvidences()) == 0 {
		t.Fatalf("configured response scanning did not execute: out=%+v err=%v", out, err)
	}
}

func TestScanResponseRequiresSite(t *testing.T) {
	rt, _, _, _, _ := setup(t)
	for _, id := range []string{"", "  "} {
		if _, err := NewServer(rt, nil).ScanResponse(context.Background(), &wafpb.HTTPResponseContext{SiteId: id}); status.Code(err) != codes.InvalidArgument {
			t.Errorf("site %q: got %v, want InvalidArgument", id, err)
		}
	}
}
