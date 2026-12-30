package rpc

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"fbiwaf/internal/config"
	"fbiwaf/internal/fusion"
	wafpb "fbiwaf/internal/pb"
	"fbiwaf/internal/site"
	"google.golang.org/protobuf/proto"
)

func TestMTLSEffectivePolicyPublicationConcurrentAndRestart(t *testing.T) {
	fixture, sc, sk, ca, credentials := setup(t)
	cloneConfig := func(in *config.Config) *config.Config {
		t.Helper()
		raw, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		out := new(config.Config)
		if err := json.Unmarshal(raw, out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	cfg := cloneConfig(fixture.Config())
	cfg.PolicyStateDir = t.TempDir()
	rt := site.New(cfg, fixture.Engine(), fixture.Log())
	t.Cleanup(rt.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	start := func(runtime *site.Runtime) wafpb.PolicySyncServiceClient {
		t.Helper()
		server, err := NewGRPCServer(runtime, Config{CertFile: sc, KeyFile: sk, ClientCAFile: ca, AllowedSPIFFEIDs: []string{"spiffe://fbiwaf/site/site-a/probe/*"}})
		if err != nil {
			t.Fatal(err)
		}
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go server.Serve(listener)
		t.Cleanup(server.Stop)
		pair := strings.Split(credentials, "|")
		conn, err := dialMTLSReady(ctx, strings.Replace(listener.Addr().String(), "127.0.0.1", "localhost", 1), pair[0], pair[1], ca)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return wafpb.NewPolicySyncServiceClient(conn)
	}
	client := start(rt)
	get := func(client wafpb.PolicySyncServiceClient) *wafpb.SitePolicySnapshot {
		t.Helper()
		p, err := client.GetSitePolicy(ctx, &wafpb.GetSitePolicyReq{SiteId: "site-a"})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	initial := get(client)
	if !initial.ObserveOnly {
		t.Fatal("monitor mode must remain observe-only")
	}
	watch, err := client.WatchPolicyChange(ctx, &wafpb.WatchPolicyReq{SiteId: "site-a"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = watch.Recv(); err != nil {
		t.Fatal(err)
	}
	baseRevision := rt.Fusion().PolicyRevision("site-a")
	for i, change := range []func(*config.Config){
		func(c *config.Config) { c.Mode = "block" },
		func(c *config.Config) { c.Rules.AuditOnly = true },
		func(c *config.Config) { c.ACL.IPWhitelist = []string{"192.0.2.9"} },
		func(c *config.Config) { c.Sites[0].Whitelist = []string{"192.0.2.10"} },
		func(c *config.Config) { c.Rules.AuditOnly = false },
		func(c *config.Config) { c.Sites[0].RunMode = "mirror" },
	} {
		next := cloneConfig(rt.Config())
		change(next)
		if err := rt.ReloadChecked(next); err != nil {
			t.Fatal(err)
		}
		snapshot, err := watch.Recv()
		if err != nil {
			t.Fatal(err)
		}
		before, _ := strconv.ParseUint(initial.Version, 10, 64)
		after, _ := strconv.ParseUint(snapshot.Version, 10, 64)
		if after <= before {
			t.Fatalf("change %d failed to increment publication: %s => %s", i, initial.Version, snapshot.Version)
		}
		if !proto.Equal(snapshot, toPolicy(rt.FusionPolicy("site-a"), "site-a", snapshot.Version)) {
			t.Fatalf("change %d changed effective semantics", i)
		}
		initial = snapshot
	}
	if rt.Fusion().PolicyRevision("site-a") != baseRevision {
		t.Fatal("effective-only changes mutated local base revision")
	}
	// Read over real mTLS while both config and base policies change. Every
	// publication revision must identify exactly one immutable wire payload.
	seen := map[string]*wafpb.SitePolicySnapshot{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	errors := make(chan error, 200)
	for reader := 0; reader < 4; reader++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := 0; n < 25; n++ {
				p, err := client.GetSitePolicy(ctx, &wafpb.GetSitePolicyReq{SiteId: "site-a"})
				if err != nil {
					errors <- err
					return
				}
				mu.Lock()
				if old := seen[p.Version]; old != nil && !proto.Equal(old, p) {
					errors <- fmt.Errorf("revision %s has different payloads", p.Version)
				}
				seen[p.Version] = p
				mu.Unlock()
			}
		}()
	}
	for n := 0; n < 15; n++ {
		next := cloneConfig(rt.Config())
		next.Rules.AuditOnly = n%2 == 0
		next.Sites[0].RunMode = ""
		next.Sites[0].Fusion.BlockThreshold = 1.01 + float64(n)/100
		next.Sites[0].Fusion.ParameterWhitelist = []fusion.ParameterWhitelistEntry{{Path: "/search", Method: "GET", Parameters: map[string]string{"q": fmt.Sprint(n)}}}
		if err := rt.ReloadChecked(next); err != nil {
			t.Fatal(err)
		}
	}
	wg.Wait()
	close(errors)
	for err := range errors {
		t.Error(err)
	}
	last := get(client)
	if len(last.ParameterWhitelist) != 1 || last.ParameterWhitelist[0].Parameters["q"] != "14" {
		t.Fatal("wire lost parameter whitelist")
	}
	consumer := fusion.NewCenter(fusion.Options{})
	defer consumer.Close()
	revision, _ := strconv.ParseUint(last.Version, 10, 64)
	if err := consumer.SetRemotePolicy("site-a", revision, fromPolicy(last)); err != nil {
		t.Fatal(err)
	}
	finalConfig := cloneConfig(rt.Config())
	rt.Close()
	restarted := site.New(finalConfig, fixture.Engine(), fixture.Log())
	t.Cleanup(restarted.Close)
	afterRestart := get(start(restarted))
	if !proto.Equal(last, afterRestart) {
		t.Fatalf("same effective config changed snapshot across restart: before=%v after=%v", last, afterRestart)
	}
	changed := cloneConfig(restarted.Config())
	changed.Sites[0].Whitelist = []string{"192.0.2.20"}
	if err := restarted.ReloadChecked(changed); err != nil {
		t.Fatal(err)
	}
	p, v, err := restarted.FusionPolicySnapshot("site-a")
	if err != nil {
		t.Fatal(err)
	}
	if v <= revision {
		t.Fatal("publication revision regressed across restart")
	}
	if err := consumer.SetRemotePolicy("site-a", v, p); err != nil {
		t.Fatal(err)
	}
	if err := consumer.SetRemotePolicy("site-a", revision, fromPolicy(last)); err == nil {
		t.Fatal("consumer downgrade protection changed")
	}
}
