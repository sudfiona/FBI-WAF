package rpc

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	wafpb "fbiwaf/internal/pb"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestHTTPCookieContextRejectsAmbiguity(t *testing.T) {
	for _, tc := range []struct {
		name             string
		headers, cookies map[string]string
	}{
		{"invalid-name", nil, map[string]string{"bad name": "v"}},
		{"separator-injection", nil, map[string]string{"token": "safe; attack=bad"}},
		{"newline", nil, map[string]string{"token": "safe\r\nX: bad"}},
		{"nonascii", nil, map[string]string{"token": "中文"}},
		{"conflict", map[string]string{"Cookie": "token=safe"}, map[string]string{"token": "bad"}},
		{"missing-map-key", map[string]string{"Cookie": "token=safe; other=bad"}, map[string]string{"token": "safe"}},
		{"extra-map-key", map[string]string{"Cookie": "token=safe"}, map[string]string{"token": "safe", "other": "bad"}},
		{"duplicate", map[string]string{"Cookie": "token=safe; token=bad"}, map[string]string{"token": "safe"}},
		{"empty-header", map[string]string{"Cookie": ""}, map[string]string{"token": "safe"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateHTTP(&wafpb.HTTPContext{Headers: tc.headers, Cookies: tc.cookies}); status.Code(err) != codes.InvalidArgument {
				t.Fatalf("ambiguous or unrepresentable cookie context accepted: %v", err)
			}
		})
	}
}

func TestHTTPCookieContextCompatibleRepresentations(t *testing.T) {
	for _, h := range []*wafpb.HTTPContext{
		{Cookies: map[string]string{"token": "space comma,value", "empty": ""}},
		{Headers: map[string]string{"cOoKiE": `token="space comma,value"; empty=`}, Cookies: map[string]string{"token": "space comma,value", "empty": ""}},
		// Existing header-only clients retain duplicate-cookie HTTP semantics.
		{Headers: map[string]string{"Cookie": "token=one; token=two"}},
	} {
		if err := validateHTTP(h); err != nil {
			t.Fatal(err)
		}
	}
	if err := (&http.Cookie{Name: "token", Value: "space comma,value"}).Valid(); err != nil {
		t.Fatal(err)
	}
}

func TestHTTPCookieContextWireRejectsBeforeDetection(t *testing.T) {
	rt, conn := eventWireClient(t, false)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	h := &wafpb.HTTPContext{SiteId: "site-a", Method: "GET", Uri: "/", Headers: map[string]string{"Cookie": "token=safe"}, Cookies: map[string]string{"token": "bad"}}
	for _, call := range []func() error{
		func() error { _, err := wafpb.NewWafSchedulerServiceClient(conn).DetectHTTP(ctx, h); return err },
		func() error { _, err := wafpb.NewSemanticEngineServiceClient(conn).Predict(ctx, h); return err },
		func() error { _, err := wafpb.NewRuleEngineServiceClient(conn).MatchRules(ctx, h); return err },
	} {
		if err := call(); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("cookie conflict accepted over wire: %v", err)
		}
		assertNoEventEffects(t, rt)
	}
}

func TestHTTPCookieContextMapOnlyRulesWire(t *testing.T) {
	rt, conn := eventWireClient(t, false)
	rt.Engine().Load(map[string]string{"cookie-test.conf": `SecRule REQUEST_COOKIES:session "@streq bad-cookie" "id:918009,phase:2,deny,status:403,log,msg:'cookie fixture',severity:'CRITICAL',setvar:tx.inbound_anomaly_score=+5"`})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	h := &wafpb.HTTPContext{SiteId: "site-a", TraceId: "cookie-map-wire", ClientIp: "192.0.2.91", Method: "GET", Uri: "/", Cookies: map[string]string{"session": "bad-cookie"}}
	matched, err := wafpb.NewRuleEngineServiceClient(conn).MatchRules(ctx, h)
	if err != nil || len(matched.GetEvidences()) != 1 || matched.Evidences[0].Extra["rule_id"] != "918009" {
		t.Fatalf("map-only cookie rule lost over wire: result=%v error=%v", matched, err)
	}
	final, err := wafpb.NewWafSchedulerServiceClient(conn).DetectHTTP(ctx, h)
	if err != nil || final.GetVerdict() != wafpb.Verdict_VERDICT_BLOCK || len(final.GetEvidences()) != 1 || final.Evidences[0].Extra["rule_id"] != "918009" {
		t.Fatalf("map-only cookie detection lost over wire: result=%v error=%v", final, err)
	}
}

func TestHTTPCookieContextNamedValuesWire(t *testing.T) {
	for _, tc := range []struct {
		name, operator   string
		headers, cookies map[string]string
		block            bool
	}{
		{"quoted-map", "@streq space comma,value", nil, map[string]string{"session": "space comma,value"}, true},
		{"quoted-header", "@streq space comma,value", map[string]string{"Cookie": `session="space comma,value"`}, nil, true},
		{"quoted-both", "@streq space comma,value", map[string]string{"Cookie": `session="space comma,value"`}, map[string]string{"session": "space comma,value"}, true},
		{"duplicate-second", "@streq blocked-marker", map[string]string{"Cookie": "session=normal; session=blocked-marker"}, nil, true},
		{"no-extra-decoding", "@streq blocked-marker", map[string]string{"Cookie": "session=%62locked-marker"}, nil, false},
		{"malformed-quote", "@rx ^bad.value$", map[string]string{"Cookie": `session=bad"value`}, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt, conn := eventWireClient(t, false)
			rt.Engine().Load(map[string]string{"cookie-test.conf": fmt.Sprintf(`SecRule REQUEST_COOKIES:session "%s" "id:918021,phase:2,deny,status:403,log,msg:'cookie fixture',severity:'CRITICAL',setvar:tx.inbound_anomaly_score=+5"`, tc.operator)})
			if errs := rt.Engine().Stats().Errors; len(errs) != 0 {
				t.Fatal(errs)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			h := &wafpb.HTTPContext{SiteId: "site-a", TraceId: "named-cookie-" + tc.name, ClientIp: "192.0.2.92", Method: "GET", Uri: "/", Headers: tc.headers, Cookies: tc.cookies}
			matched, err := wafpb.NewRuleEngineServiceClient(conn).MatchRules(ctx, h)
			if err != nil {
				t.Fatal(err)
			}
			final, err := wafpb.NewWafSchedulerServiceClient(conn).DetectHTTP(ctx, h)
			if err != nil {
				t.Fatal(err)
			}
			wantCount, wantVerdict := 0, wafpb.Verdict_VERDICT_ALLOW
			if tc.block {
				wantCount, wantVerdict = 1, wafpb.Verdict_VERDICT_BLOCK
			}
			if len(matched.Evidences) != wantCount || len(final.Evidences) != wantCount || final.Verdict != wantVerdict {
				t.Fatalf("wire verdict=%v want=%v match_evidences=%d final_evidences=%d want=%d", final.Verdict, wantVerdict, len(matched.Evidences), len(final.Evidences), wantCount)
			}
			if tc.block && (matched.Evidences[0].Extra["rule_id"] != "918021" || final.Evidences[0].Extra["rule_id"] != "918021") {
				t.Fatal("wire detection lost expected rule identity")
			}
			if !tc.block {
				assertNoEventEffects(t, rt)
			}
		})
	}
}
