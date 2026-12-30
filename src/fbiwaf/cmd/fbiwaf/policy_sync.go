package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"os"
	"regexp"
	"strings"
	"sync"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
	wafpb "fbiwaf/internal/pb"
	wafrpc "fbiwaf/internal/rpc"
	"fbiwaf/internal/site"
	"google.golang.org/grpc"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials"
)

var policySyncProbeID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

func policySyncTLS(p config.PolicySync, base string) (*tls.Config, error) {
	pair, err := tls.LoadX509KeyPair(resolveGRPCPath(base, p.ClientCertFile), resolveGRPCPath(base, p.ClientKeyFile))
	if err != nil {
		return nil, fmt.Errorf("load client certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, err
	}
	if len(leaf.URIs) != 1 {
		return nil, fmt.Errorf("client certificate requires one site SPIFFE URI")
	}
	u := leaf.URIs[0]
	expected := "spiffe://fbiwaf/site/" + p.SiteID + "/probe/"
	if u.Scheme != "spiffe" || u.Host != "fbiwaf" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.RawPath != "" || !strings.HasPrefix(u.String(), expected) || !policySyncProbeID.MatchString(strings.TrimPrefix(u.String(), expected)) {
		return nil, fmt.Errorf("client certificate does not identify the configured site")
	}
	data, err := os.ReadFile(resolveGRPCPath(base, p.CAFile))
	if err != nil {
		return nil, fmt.Errorf("load controller CA: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(data) {
		return nil, fmt.Errorf("controller CA has no PEM certificates")
	}
	return &tls.Config{Certificates: []tls.Certificate{pair}, RootCAs: roots, ServerName: p.ServerName, MinVersion: tls.VersionTLS12}, nil
}

func startPolicySync(cfg *config.Config, rt *site.Runtime, alog *audit.Logger, base string) func() {
	if cfg == nil || !cfg.PolicySync.Enabled {
		return func() {}
	}
	p := cfg.PolicySync
	diagnose := func(message string) {
		log.Printf("[policy_sync] site=%s %s; using last-good/local policy until synchronization succeeds", p.SiteID, message)
		if alog != nil {
			alog.Write(audit.Event{Msg: "policy_sync: " + message})
		}
	}
	if err := config.ValidatePolicySync(p, cfg.Sites); err != nil {
		diagnose(err.Error())
		return func() {}
	}
	if err := rt.Fusion().ExpectRemotePolicy(p.SiteID); err != nil {
		diagnose(err.Error())
		return func() {}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		tc, err := policySyncTLS(p, base)
		if err != nil {
			diagnose(err.Error())
			return
		}
		// The endpoint is a validated host:port. Keep the previous passthrough
		// resolution and asynchronous startup behavior when leaving idle mode.
		conn, err := grpc.NewClient("passthrough:///"+p.Endpoint, grpc.WithTransportCredentials(credentials.NewTLS(tc)), grpc.WithLocalDNSResolution())
		if err != nil {
			diagnose(err.Error())
			return
		}
		defer conn.Close()
		conn.Connect()
		monitorDone := make(chan struct{})
		monitorCtx, stopMonitor := context.WithCancel(ctx)
		go func() {
			defer close(monitorDone)
			for {
				state := conn.GetState()
				if state == connectivity.TransientFailure {
					diagnose("controller connection unavailable")
				}
				if !conn.WaitForStateChange(monitorCtx, state) {
					return
				}
			}
		}()
		err = wafrpc.FollowSitePolicies(ctx, wafpb.NewPolicySyncServiceClient(conn), rt.Fusion(), p.NodeID, p.SiteID)
		stopMonitor()
		<-monitorDone
		if ctx.Err() == nil {
			diagnose(fmt.Sprintf("subscription stopped: %v", err))
		}
	}()
	var once sync.Once
	return func() { once.Do(func() { cancel(); <-done }) }
}
