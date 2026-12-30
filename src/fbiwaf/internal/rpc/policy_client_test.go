package rpc

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"fbiwaf/internal/fusion"
	wafpb "fbiwaf/internal/pb"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestSitePolicyMTLSIsolationAndReconnect(t *testing.T) {
	rt, sc, sk, ca, client := setup(t)
	cfg := Config{CertFile: sc, KeyFile: sk, ClientCAFile: ca, AllowedSPIFFEIDs: []string{"spiffe://fbiwaf/site/site-a/probe/*", "spiffe://fbiwaf/site/site-b/probe/*"}}
	start := func(address string) (*grpc.Server, string) {
		t.Helper()
		listener, err := net.Listen("tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		server, err := NewGRPCServer(rt, cfg)
		if err != nil {
			t.Fatal(err)
		}
		go server.Serve(listener)
		t.Cleanup(server.Stop)
		return server, listener.Addr().String()
	}
	server, address := start("127.0.0.1:0")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	dial := func(cert, key string) wafpb.PolicySyncServiceClient {
		t.Helper()
		conn, err := dialMTLSReady(ctx, strings.Replace(address, "127.0.0.1", "localhost", 1), cert, key, ca)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return wafpb.NewPolicySyncServiceClient(conn)
	}
	pair := strings.Split(client, "|")
	a := dial(pair[0], pair[1])
	b := dial(filepath.Join(filepath.Dir(ca), "client-b.pem"), filepath.Join(filepath.Dir(ca), "client-b-key.pem"))
	for _, item := range []struct {
		client     wafpb.PolicySyncServiceClient
		own, other string
	}{{a, "site-a", "site-b"}, {b, "site-b", "site-a"}} {
		snap, err := item.client.GetSitePolicy(ctx, &wafpb.GetSitePolicyReq{SiteId: item.own})
		if err != nil || snap.SiteId != item.own {
			t.Fatalf("read own site: %v %v", snap, err)
		}
		if _, err := item.client.GetSitePolicy(ctx, &wafpb.GetSitePolicyReq{SiteId: item.other}); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("cross-site read: %v", err)
		}
		for _, siteID := range []string{"", item.own, item.other} {
			watchCtx, stop := context.WithCancel(ctx)
			stream, err := item.client.WatchPolicyChange(watchCtx, &wafpb.WatchPolicyReq{NodeId: item.other, SiteId: siteID})
			if err != nil {
				stop()
				t.Fatal(err)
			}
			snapshot, err := stream.Recv()
			stop()
			if siteID == item.other {
				if status.Code(err) != codes.PermissionDenied {
					t.Fatalf("cross-site watch: %v", err)
				}
			} else if err != nil || snapshot.SiteId != item.own {
				t.Fatalf("scoped watch: %v %v", snapshot, err)
			}
		}
	}
	if _, err := a.GetSitePolicy(ctx, &wafpb.GetSitePolicyReq{}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("empty read: %v", err)
	}
	center := fusion.NewCenter(fusion.Options{})
	defer center.Close()
	followCtx, stop := context.WithCancel(ctx)
	defer stop()
	done := make(chan error, 1)
	go func() { done <- FollowSitePolicies(followCtx, a, center, "test", "site-a") }()
	waitFor := func(predicate func() bool) {
		t.Helper()
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for !predicate() {
			select {
			case <-ctx.Done():
				t.Fatal("policy convergence timed out")
			case <-ticker.C:
			}
		}
	}
	published, err := a.GetSitePolicy(ctx, &wafpb.GetSitePolicyReq{SiteId: "site-a"})
	if err != nil {
		t.Fatal(err)
	}
	revision, err := strconv.ParseUint(published.Version, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	waitFor(func() bool { return center.PolicyRevision("site-a") == revision })
	server.Stop()
	p := rt.Fusion().Policy("site-a")
	p.BlockThreshold = 1.1
	if err := rt.Fusion().SetPolicy("site-a", p); err != nil {
		t.Fatal(err)
	}
	start(address)
	waitFor(func() bool { return center.Policy("site-a").BlockThreshold == 1.1 })
	if center.Policy("site-b").BlockThreshold != fusion.DefaultPolicy().BlockThreshold {
		t.Fatal("other site cache mutated")
	}
	stop()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancel: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("consumer did not cancel")
	}
	if err := FollowSitePolicies(ctx, a, center, "test", "site-b"); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("consumer cross-site: %v", err)
	}
}

type policyTestClient struct {
	wafpb.PolicySyncServiceClient
	snapshots     []*wafpb.SitePolicySnapshot
	streamContext context.Context
}

func (c *policyTestClient) WatchPolicyChange(ctx context.Context, _ *wafpb.WatchPolicyReq, _ ...grpc.CallOption) (grpc.ServerStreamingClient[wafpb.SitePolicySnapshot], error) {
	c.streamContext = ctx
	return &policyTestStream{snapshots: c.snapshots}, nil
}

type policyTestStream struct {
	grpc.ServerStreamingClient[wafpb.SitePolicySnapshot]
	snapshots []*wafpb.SitePolicySnapshot
}

func (s *policyTestStream) Recv() (*wafpb.SitePolicySnapshot, error) {
	if len(s.snapshots) == 0 {
		return nil, status.Error(codes.PermissionDenied, "stop")
	}
	snapshot := s.snapshots[0]
	s.snapshots = s.snapshots[1:]
	return snapshot, nil
}

func TestPolicyConsumerRejectsOutOfScopeSnapshots(t *testing.T) {
	for _, siteID := range []string{"site-a", ""} {
		t.Run("scope="+siteID, func(t *testing.T) {
			center := fusion.NewCenter(fusion.Options{})
			defer center.Close()
			p := fusion.DefaultPolicy()
			p.BlockThreshold = 1.1
			client := &policyTestClient{snapshots: []*wafpb.SitePolicySnapshot{toPolicy(p, "site-a", "10"), toPolicy(p, "site-b", "11")}}
			if err := FollowSitePolicies(context.Background(), client, center, "node", siteID); err == nil || !strings.Contains(err.Error(), "scope") {
				t.Fatalf("scope error: %v", err)
			}
			if center.Policy("site-a").BlockThreshold != 1.1 || center.Policy("site-b").BlockThreshold != fusion.DefaultPolicy().BlockThreshold {
				t.Fatal("snapshot scope was not enforced before cache mutation")
			}
			if client.streamContext.Err() != context.Canceled {
				t.Fatal("rejected stream was not canceled")
			}
		})
	}
}
