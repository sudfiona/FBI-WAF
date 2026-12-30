package rpc

import (
	"context"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"fbiwaf/internal/fusion"
	wafpb "fbiwaf/internal/pb"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func TestNormalizedPolicyProtobufRoundTrip(t *testing.T) {
	p := fusion.PlanPolicy()
	p.Version = "42"
	p.AdminMaxBanTTLSec = 1200
	p.ParameterWhitelist = []fusion.ParameterWhitelistEntry{{Path: "/health", Method: "GET", Parameters: map[string]string{"mode": "check"}}}
	encoded := toPolicy(p, "site-a", p.Version)
	if encoded.SchemaVersion != PolicySchemaVersion {
		t.Fatalf("missing schema capability: %v", encoded)
	}
	raw, err := proto.Marshal(encoded)
	if err != nil {
		t.Fatal(err)
	}
	var decoded wafpb.SitePolicySnapshot
	if err := proto.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	got := fromPolicy(&decoded)
	if !reflect.DeepEqual(got, p) {
		t.Fatalf("policy field loss: got=%+v want=%+v", got, p)
	}
	got.ModuleWeightMap[fusion.ModuleRuleEngine] = 1
	got.ParameterWhitelist[0].Parameters["mode"] = "changed"
	if decoded.ModuleWeightMap[int32(fusion.ModuleRuleEngine)] == 1 || decoded.ParameterWhitelist[0].Parameters["mode"] != "check" {
		t.Fatal("policy conversion aliases protobuf maps")
	}
}

func normalizedWireResult() fusion.Result {
	return fusion.Result{TraceID: "wire-trace", Source: fusion.ModuleSemanticEngine, Status: fusion.ModuleSuccess, Score: .84, CriticalConfirmed: true, Conflict: true, Verdict: fusion.Observe, RiskLevel: fusion.RiskHigh, Confidence: .93, Diagnostics: []string{"model_ready"}, Evidences: []fusion.Evidence{{Source: fusion.ModuleSemanticEngine, Position: "ARGS:q", AttackType: "sqli", Confidence: .93, Reason: "confirmed", PayloadSnippet: "sample", Extra: map[string]string{"model": "v1"}}}}
}

func assertNormalizedWireResult(t *testing.T, got *wafpb.ModuleDetectResult) {
	t.Helper()
	if got.Status != string(fusion.ModuleSuccess) || got.Score != .84 || !got.CriticalConfirmed || !got.Conflict || got.Confidence != .93 || len(got.Diagnostics) != 1 || got.Diagnostics[0] != "model_ready" || len(got.Evidences) != 1 || got.Evidences[0].Position != "ARGS:q" {
		t.Fatalf("normalized result field loss: %v", got)
	}
}

func TestNormalizedResultAndFinalProtobufRoundTrip(t *testing.T) {
	r := normalizedWireResult()
	f := fusion.FinalVerdict{TraceID: r.TraceID, SiteID: "site-a", Verdict: fusion.Observe, RiskLevel: fusion.RiskHigh, Score: .84, RawScore: .42, ExecutedWeight: .5, Confidence: .93, CapabilityInsufficient: true, ConflictPendingReview: true, ExecutedModules: []fusion.Source{fusion.ModuleSemanticEngine}, EffectiveWeights: map[fusion.Source]float64{fusion.ModuleSemanticEngine: 1}, ModuleStatuses: map[fusion.Source]fusion.ModuleStatus{fusion.ModuleSemanticEngine: fusion.ModuleSuccess, fusion.ModuleRuleEngine: fusion.ModuleTimeout}, ModuleOutputs: []fusion.Result{r}, Evidences: r.Evidences, Diagnostics: []string{"capacity"}}
	wire := toFinal(f)
	raw, err := proto.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	var decoded wafpb.FinalVerdict
	if err := proto.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.ModuleOutputs) != 1 {
		t.Fatalf("lost module outputs: %v", &decoded)
	}
	assertNormalizedWireResult(t, decoded.ModuleOutputs[0])
	if decoded.RawScore != .42 || decoded.ExecutedWeight != .5 || decoded.Confidence != .93 || !decoded.CapabilityInsufficient || !decoded.ConflictPendingReview || !reflect.DeepEqual(decoded.ExecutedModules, []wafpb.ModuleSource{wafpb.ModuleSource_MODULE_SEMANTIC_ENGINE}) || decoded.EffectiveWeights[int32(fusion.ModuleSemanticEngine)] != 1 || decoded.ModuleStatuses[int32(fusion.ModuleRuleEngine)] != string(fusion.ModuleTimeout) || decoded.Evidences[0].Position != "ARGS:q" {
		t.Fatalf("normalized final field loss: %v", &decoded)
	}
	wire.EffectiveWeights[int32(fusion.ModuleSemanticEngine)] = .1
	wire.ModuleStatuses[int32(fusion.ModuleRuleEngine)] = "changed"
	wire.ModuleOutputs[0].Diagnostics[0] = "changed"
	if f.EffectiveWeights[fusion.ModuleSemanticEngine] != 1 || f.ModuleStatuses[fusion.ModuleRuleEngine] != fusion.ModuleTimeout || f.ModuleOutputs[0].Diagnostics[0] != "model_ready" {
		t.Fatal("final conversion aliases domain fields")
	}
	r.Status = fusion.ModuleStatus("bad\xff")
	r.Diagnostics = []string{"bad\xff"}
	if _, err := proto.Marshal(toModuleResult(r)); err != nil {
		t.Fatalf("diagnostic UTF8 not normalized: %v", err)
	}
}

func TestPolicyConsumerRejectsSchemaDowngradeWithoutMutation(t *testing.T) {
	for _, tc := range []struct {
		name     string
		current  fusion.Policy
		snapshot *wafpb.SitePolicySnapshot
		reject   bool
	}{
		{"legacy_old_server", fusion.DefaultPolicy(), func() *wafpb.SitePolicySnapshot {
			p := toPolicy(fusion.DefaultPolicy(), "site-a", "10")
			p.SchemaVersion = 0
			return p
		}(), false},
		{"normalized_missing_schema", fusion.PlanPolicy(), func() *wafpb.SitePolicySnapshot {
			p := toPolicy(fusion.PlanPolicy(), "site-a", "10")
			p.SchemaVersion = 0
			return p
		}(), true},
		{"local_normalized_old_server", fusion.PlanPolicy(), func() *wafpb.SitePolicySnapshot {
			p := toPolicy(fusion.DefaultPolicy(), "site-a", "10")
			p.SchemaVersion = 0
			return p
		}(), true},
		{"unknown_schema", fusion.DefaultPolicy(), func() *wafpb.SitePolicySnapshot {
			p := toPolicy(fusion.PlanPolicy(), "site-a", "10")
			p.SchemaVersion = 2
			return p
		}(), true},
		{"normalized_supported", fusion.PlanPolicy(), toPolicy(fusion.PlanPolicy(), "site-a", "10"), false},
		{"live_profile_upgrade", fusion.DefaultPolicy(), toPolicy(fusion.PlanPolicy(), "site-a", "10"), true},
		{"live_profile_downgrade", fusion.PlanPolicy(), toPolicy(fusion.DefaultPolicy(), "site-a", "10"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			center := fusion.NewCenter(fusion.Options{})
			defer center.Close()
			if err := center.SetPolicy("site-a", tc.current); err != nil {
				t.Fatal(err)
			}
			before := center.PolicyRevision("site-a")
			client := &policyTestClient{snapshots: []*wafpb.SitePolicySnapshot{tc.snapshot}}
			err := FollowSitePolicies(context.Background(), client, center, "node", "site-a")
			if tc.reject {
				if err == nil || !strings.Contains(err.Error(), "schema") {
					t.Fatalf("missing schema rejection: %v", err)
				}
				if center.PolicyRevision("site-a") != before || center.Policy("site-a").DecisionProfile != tc.current.DecisionProfile {
					t.Fatal("rejected schema changed last-good policy")
				}
			} else if center.Policy("site-a").DecisionProfile != tc.snapshot.DecisionProfile || center.PolicyRevision("site-a") == before {
				t.Fatalf("supported policy not consumed: %v", err)
			}
			if client.streamContext.Err() != context.Canceled {
				t.Fatal("stream not canceled")
			}
		})
	}
	// Once normalized was received, an old peer must not downgrade on the next snapshot.
	center := fusion.NewCenter(fusion.Options{})
	defer center.Close()
	if err := center.SetPolicy("site-a", fusion.PlanPolicy()); err != nil {
		t.Fatal(err)
	}
	old := toPolicy(fusion.DefaultPolicy(), "site-a", "11")
	old.SchemaVersion = 0
	client := &policyTestClient{snapshots: []*wafpb.SitePolicySnapshot{toPolicy(fusion.PlanPolicy(), "site-a", "10"), old}}
	if err := FollowSitePolicies(context.Background(), client, center, "node", "site-a"); err == nil || !strings.Contains(err.Error(), "schema") {
		t.Fatalf("late downgrade accepted: %v", err)
	}
	if center.Policy("site-a").DecisionProfile != fusion.DecisionProfileNormalizedV1 || center.PolicyRevision("site-a") != 10 {
		t.Fatal("late downgrade mutated cache")
	}
}

func TestNormalizedTransportMTLSAndSchemaNegotiation(t *testing.T) {
	rt, sc, sk, ca, client := setup(t)
	p := fusion.PlanPolicy()
	if err := rt.Fusion().SetPolicy("site-a", p); err != nil {
		t.Fatal(err)
	}
	if err := rt.Fusion().Register(fusion.ModuleSemanticEngine, func(_ context.Context, h fusion.HTTPContext) (fusion.Result, error) {
		r := normalizedWireResult()
		r.TraceID = h.TraceID
		return r, nil
	}, fusion.ModuleOptions{}); err != nil {
		t.Fatal(err)
	}
	server, err := NewGRPCServer(rt, Config{CertFile: sc, KeyFile: sk, ClientCAFile: ca, AllowedSPIFFEIDs: []string{"spiffe://fbiwaf/site/site-a/probe/*"}})
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go server.Serve(listener)
	defer server.Stop()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pair := strings.Split(client, "|")
	conn, err := dialMTLSReady(ctx, strings.Replace(listener.Addr().String(), "127.0.0.1", "localhost", 1), pair[0], pair[1], ca)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	policies := wafpb.NewPolicySyncServiceClient(conn)
	for _, schema := range []uint32{0, 2} {
		if _, err := policies.GetSitePolicy(ctx, &wafpb.GetSitePolicyReq{SiteId: "site-a", SupportedSchemaVersion: schema}); status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("Get schema=%d: %v", schema, err)
		}
		stream, err := policies.WatchPolicyChange(ctx, &wafpb.WatchPolicyReq{SiteId: "site-a", SupportedSchemaVersion: schema})
		if err == nil {
			_, err = stream.Recv()
		}
		if status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("Watch schema=%d: %v", schema, err)
		}
	}
	snap, err := policies.GetSitePolicy(ctx, &wafpb.GetSitePolicyReq{SiteId: "site-a", SupportedSchemaVersion: PolicySchemaVersion})
	if err != nil {
		t.Fatal(err)
	}
	if snap.DecisionProfile != fusion.DecisionProfileNormalizedV1 || snap.AdminMaxBanTtlSec != p.AdminMaxBanTTLSec || snap.SchemaVersion != PolicySchemaVersion {
		t.Fatalf("mTLS lost policy: %v", snap)
	}
	stream, err := policies.WatchPolicyChange(ctx, &wafpb.WatchPolicyReq{SiteId: "site-a", SupportedSchemaVersion: PolicySchemaVersion})
	if err != nil {
		t.Fatal(err)
	}
	watch, err := stream.Recv()
	if err != nil || !proto.Equal(snap, watch) {
		t.Fatalf("mTLS watch differs: %v %v", watch, err)
	}
	h := &wafpb.HTTPContext{TraceId: "wire-trace", SiteId: "site-a", ClientIp: "192.0.2.10", Method: "GET", Uri: "/", RawPath: "/", Headers: map[string]string{"Host": "a.local"}}
	result, err := wafpb.NewSemanticEngineServiceClient(conn).Predict(ctx, h)
	if err != nil {
		t.Fatal(err)
	}
	assertNormalizedWireResult(t, result)
	rule, err := wafpb.NewRuleEngineServiceClient(conn).MatchRules(ctx, h)
	if err != nil {
		t.Fatal(err)
	}
	if rule.Status != string(fusion.ModuleSuccess) {
		t.Fatalf("rule success lost: %v", rule)
	}
	final, err := wafpb.NewWafSchedulerServiceClient(conn).DetectHTTP(ctx, h)
	if err != nil {
		t.Fatal(err)
	}
	if len(final.ExecutedModules) == 0 || len(final.ModuleOutputs) == 0 || len(final.EffectiveWeights) == 0 || len(final.ModuleStatuses) == 0 || final.Confidence == 0 || !final.ConflictPendingReview {
		t.Fatalf("mTLS final metadata lost: %v", final)
	}
	// A timeout is unavailable capacity, never a successful ALLOW/no-hit.
	if err := rt.Fusion().Register(fusion.ModuleSemanticEngine, func(ctx context.Context, _ fusion.HTTPContext) (fusion.Result, error) {
		<-ctx.Done()
		return fusion.Result{}, ctx.Err()
	}, fusion.ModuleOptions{Timeout: time.Millisecond}); err != nil {
		t.Fatal(err)
	}
	timeout, err := wafpb.NewSemanticEngineServiceClient(conn).Predict(ctx, h)
	if err != nil {
		t.Fatal(err)
	}
	if timeout.Status != string(fusion.ModuleTimeout) || timeout.TraceId != h.TraceId || len(timeout.Diagnostics) == 0 || timeout.Verdict == wafpb.Verdict_VERDICT_ALLOW {
		t.Fatalf("timeout masquerades as no-hit: %v", timeout)
	}
	// An already-open legacy watch cannot receive a normalized publication
	// after the server changes policy; negotiation is rechecked on every tick.
	if err := rt.Fusion().SetPolicy("site-a", fusion.DefaultPolicy()); err != nil {
		t.Fatal(err)
	}
	legacy, err := policies.WatchPolicyChange(ctx, &wafpb.WatchPolicyReq{SiteId: "site-a"})
	if err != nil {
		t.Fatal(err)
	}
	if snapshot, err := legacy.Recv(); err != nil || snapshot.DecisionProfile != "" {
		t.Fatalf("legacy initial policy: %v %v", snapshot, err)
	}
	if err := rt.Fusion().SetPolicy("site-a", p); err != nil {
		t.Fatal(err)
	}
	if snapshot, err := legacy.Recv(); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("legacy stream accepted normalized policy: %v %v", snapshot, err)
	}
}
