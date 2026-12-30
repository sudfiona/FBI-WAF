package main

import (
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
	"fbiwaf/internal/fusion"
	wafrpc "fbiwaf/internal/rpc"
	"fbiwaf/internal/rules"
	"fbiwaf/internal/site"
)

func TestStartupPolicySyncMTLSAndStop(t *testing.T) {
	t.Setenv("FBIWAF_GRPC_LISTEN", "")
	base := t.TempDir()
	ca := issueAdminTestCertificate(t, nil, true, false)
	serverCert := issueAdminTestCertificate(t, ca, false, false)
	clientCert := issueAdminTestCertificate(t, ca, false, true)
	writePair := func(name string, cert *adminTestCertificate) {
		key, err := x509.MarshalECPrivateKey(cert.key)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(base, name+".crt"), cert.pem, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(base, name+".key"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: key}), 0600); err != nil {
			t.Fatal(err)
		}
	}
	writePair("server", serverCert)
	writePair("client", clientCert)
	if err := os.WriteFile(filepath.Join(base, "ca.crt"), ca.pem, 0600); err != nil {
		t.Fatal(err)
	}
	logger, err := audit.New(filepath.Join(base, "audit"), 1, 100, false)
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()
	makeRuntime := func() (*site.Runtime, *config.Config) {
		p := fusion.DefaultPolicy()
		cfg := &config.Config{Mode: config.ModeMonitor, Sites: []config.Site{{ID: "site-one", Name: "one", Domains: []string{"one.local"}, Upstream: "http://127.0.0.1:1", Fusion: &p}}}
		rt := site.New(cfg, rules.New(rules.Options{}), logger)
		t.Cleanup(rt.Close)
		return rt, cfg
	}
	controller, _ := makeRuntime()
	edge, cfg := makeRuntime()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	g, err := wafrpc.NewGRPCServer(controller, wafrpc.Config{CertFile: filepath.Join(base, "server.crt"), KeyFile: filepath.Join(base, "server.key"), ClientCAFile: filepath.Join(base, "ca.crt"), AllowedSPIFFEIDs: []string{"spiffe://fbiwaf/site/site-one/probe/*"}})
	if err != nil {
		t.Fatal(err)
	}
	go g.Serve(listener)
	defer g.Stop()
	p := controller.Fusion().Policy("site-one")
	p.BlockThreshold = 1.1
	if err := controller.Fusion().SetPolicy("site-one", p); err != nil {
		t.Fatal(err)
	}
	cfg.PolicySync = config.PolicySync{Enabled: true, Endpoint: listener.Addr().String(), SiteID: "site-one", NodeID: "edge", ClientCertFile: "client.crt", ClientKeyFile: "client.key", CAFile: "ca.crt", ServerName: "127.0.0.1"}
	started := time.Now()
	stop, _, err := startGRPCServer(cfg, edge, logger, base)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	if time.Since(started) > time.Second {
		t.Fatal("startup blocked on outbound connection")
	}
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for edge.Fusion().Policy("site-one").BlockThreshold != 1.1 {
		select {
		case <-deadline.C:
			t.Fatal("startup subscriber did not apply policy")
		case <-tick.C:
		}
	}
	stop()
	stop()
	p.BlockThreshold = 1.2
	if err := controller.Fusion().SetPolicy("site-one", p); err != nil {
		t.Fatal(err)
	}
	if edge.Fusion().Policy("site-one").BlockThreshold != 1.1 {
		t.Fatal("stopped subscriber mutated cache")
	}
	// Invalid certificate scope is rejected locally before a connection is made.
	wrong := cfg.PolicySync
	wrong.SiteID = "other"
	if _, err := policySyncTLS(wrong, base); err == nil {
		t.Fatal("cross-site certificate accepted")
	}
	// An unavailable controller returns immediately and cleanup joins all workers.
	cfg.PolicySync.Endpoint = "127.0.0.1:1"
	started = time.Now()
	stop = startPolicySync(cfg, edge, logger, base)
	stop()
	if time.Since(started) > time.Second {
		t.Fatal("unavailable controller blocked lifecycle")
	}
	cfg.PolicySync.ClientCertFile = "missing.crt"
	stop = startPolicySync(cfg, edge, logger, base)
	stop()
	if edge.Fusion().Policy("site-one").BlockThreshold != 1.1 {
		t.Fatal("TLS failure discarded last-good policy")
	}
}
