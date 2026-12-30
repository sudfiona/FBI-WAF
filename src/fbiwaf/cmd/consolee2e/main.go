// Command consolee2e starts the real admin handler with disposable state for
// the browser E2E suite. It is test tooling, not part of the production binary.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"fbiwaf/internal/admin"
	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
	"fbiwaf/internal/fusion"
	"fbiwaf/internal/rules"
	"fbiwaf/internal/ruleset"
	"fbiwaf/internal/site"
)

func main() {
	addr := flag.String("listen", "127.0.0.1:0", "loopback listener address")
	stateDir := flag.String("state-dir", "", "required private disposable state directory")
	readyFile := flag.String("ready-file", "", "optional file receiving the selected URL")
	flag.Parse()
	if *stateDir == "" || *readyFile == "" {
		fatal("-state-dir and -ready-file are required")
	}
	listener, err := net.Listen("tcp", *addr)
	if err != nil {
		fatal("listen: %v", err)
	}
	adminAddr := listener.Addr().String()
	if !strings.HasPrefix("http://"+adminAddr, "http://127.0.0.1:") && !strings.HasPrefix("http://"+adminAddr, "http://[::1]:") {
		_ = listener.Close()
		fatal("refusing non-loopback listener %s", adminAddr)
	}
	if err := os.MkdirAll(*stateDir, 0700); err != nil {
		fatal("create state directory: %v", err)
	}
	configPath := filepath.Join(*stateDir, "runtime-config.json")
	if err := os.Setenv("FBIWAF_DATA_DIR", filepath.Join(*stateDir, "tamper")); err != nil {
		fatal("set disposable tamper directory: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(*stateDir, "tamper"), 0700); err != nil {
		fatal("create disposable tamper directory: %v", err)
	}
	brokenID := "e2e-tamper-unavailable"
	brokenHash := sha256.Sum256([]byte(brokenID))
	if err := os.WriteFile(filepath.Join(*stateDir, "tamper", fmt.Sprintf("tamper-site-%x.json", brokenHash)), []byte("invalid synthetic baseline"), 0600); err != nil {
		fatal("create unavailable tamper fixture: %v", err)
	}
	cfg := config.Default()
	cfg.Server.AdminListen = adminAddr
	// A valid listener placeholder keeps the real config validator satisfied;
	// the fixture starts only the isolated admin listener below.
	cfg.Server.HTTPListen, cfg.Server.HTTPSListen = "127.0.0.1:18080", ""
	cfg.Server.TrustedProxies = nil
	// Synthetic fixture secret keeps whole-config PUT validation representative.
	cfg.Admin = config.Admin{Listen: adminAddr, User: "e2e-admin", Password: "e2e-password", Secret: "synthetic-console-e2e-secret-2026-only", AllowPlain: true}
	cfg.Audit = config.Audit{Dir: filepath.Join(*stateDir, "audit"), RetainDays: 1, MaxEvents: 1000}
	cfg.FeedbackDir = filepath.Join(*stateDir, "feedback")
	cfg.PolicyStateDir = filepath.Join(*stateDir, "policy")
	cfg.Rules.Files = nil
	cfg.Subscribe.Enabled = false
	cfg.Mode = config.ModeBlock
	policy := fusion.DefaultPolicy()
	policy.AutoBanTTLSec = 0
	cfg.Sites = []config.Site{{ID: "e2e-site", Name: "E2E controlled site", Domains: []string{"e2e.example.test"}, Upstream: "http://127.0.0.1:9", Mode: config.ModeBlock, RunMode: "reverse_proxy", Fusion: &policy, Tamper: true, CC: config.CC{Enabled: false}}, {ID: brokenID, Name: "E2E unavailable baseline", Domains: []string{"unavailable.example.test"}, Upstream: "http://127.0.0.1:9", Tamper: true}}
	serialized, err := json.Marshal(cfg)
	if err != nil {
		fatal("serialize test configuration: %v", err)
	}
	if err := os.WriteFile(configPath, serialized, 0600); err != nil {
		fatal("write disposable configuration: %v", err)
	}
	engine := rules.New(rules.Options{Paranoia: cfg.Rules.Paranoia, InboundThreshold: cfg.Rules.InboundThreshold, OutboundThreshold: cfg.Rules.OutboundThreshold, Semantic: true})
	engine.Load(ruleset.Load())
	logger, err := audit.New(cfg.Audit.Dir, 1, 1000, false)
	if err != nil {
		fatal("initialize disposable audit storage: %v", err)
	}
	runtime := site.New(cfg, engine, logger)
	if err := runtime.Fusion().PolicyStateError(); err != nil {
		runtime.Close()
		_ = logger.Close()
		fatal("initialize disposable fusion policy state: %v", err)
	}
	server := admin.New(runtime, cfg, configPath)
	defer server.Close()
	defer runtime.Close()
	defer logger.Close()

	// Seed one clearly synthetic alert through the production fusion event path.
	center := runtime.Fusion()
	if err := center.Heartbeat(fusion.Probe{ID: "e2e-fixture-probe", SiteID: "e2e-site", Runtime: "fixture", Version: "controlled-test"}); err != nil {
		fatal("register controlled fixture probe: %v", err)
	}
	out := center.ReportRASP(fusion.Event{EventID: "fixture-alert-1", TraceID: "e2e-fixture-trace", ProbeID: "e2e-fixture-probe", SiteID: "e2e-site", ClientIP: "192.0.2.77", RiskLevel: fusion.RiskCritical, HookType: "controlled.synthetic", Statement: "SYNTHETIC FIXTURE ONLY: no real request or user data", Path: "/fixture/synthetic"})
	if !out.Accepted || out.AlertID == "" {
		fatal("record controlled fixture alert: %+v", out)
	}
	// The real feedback endpoint requires an exact retained request capture.
	// Record a wholly synthetic GET through the production fusion API, then
	// attach the synthetic RASP evidence to that trace for a valid FP action.
	request := fusion.HTTPContext{TraceID: "e2e-fp-trace", SiteID: "e2e-site", ClientIP: "192.0.2.78", Method: "GET", URI: "/fixture/benign?q=synthetic", RawPath: "/fixture/benign", Headers: map[string]string{"Accept": "text/plain"}}
	center.Detect(context.Background(), request, nil)
	center.ReportRASP(fusion.Event{EventID: "fixture-alert-fp", TraceID: request.TraceID, ProbeID: "e2e-fixture-probe", SiteID: request.SiteID, ClientIP: request.ClientIP, RiskLevel: fusion.RiskCritical, HookType: "controlled.synthetic", Statement: "SYNTHETIC FIXTURE ONLY: no real request or user data", Path: request.RawPath})

	url := "http://" + listener.Addr().String() + "/"
	if !strings.HasPrefix(url, "http://127.0.0.1:") && !strings.HasPrefix(url, "http://[::1]:") {
		_ = listener.Close()
		fatal("refusing non-loopback listener %s", url)
	}
	if err := os.WriteFile(*readyFile, []byte(url), 0600); err != nil {
		_ = listener.Close()
		fatal("write ready file: %v", err)
	}
	fmt.Printf("E2E fixture ready: %s state=%s\n", url, *stateDir)
	httpServer := &http.Server{Handler: server.Handler(), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := httpServer.Serve(listener); err != nil && err != http.ErrServerClosed {
			fmt.Fprintf(os.Stderr, "admin server: %v\n", err)
		}
	}()
	// The parent test process owns termination and temporary-directory cleanup.
	select {}
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "consolee2e: "+format+"\n", args...)
	os.Exit(2)
}
