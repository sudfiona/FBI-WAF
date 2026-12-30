package site

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
	"fbiwaf/internal/rules"
)

func TestMultiUpstreamHTTPHTTPSCoexistCustomHostAndWRR(t *testing.T) {
	var httpHits, httpsHits atomic.Int64
	var gotHTTPHost, gotHTTPSHost, gotSNI atomic.Value

	// Origin 1: plain HTTP on dynamic port A
	httpOrigin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpHits.Add(1)
		gotHTTPHost.Store(r.Host)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("from-http"))
	}))
	defer httpOrigin.Close()

	// Origin 2: HTTPS on dynamic port B (verifies HTTP + HTTPS coexistence + custom Host + TLS SNI)
	httpsOrigin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpsHits.Add(1)
		gotHTTPSHost.Store(r.Host)
		if r.TLS != nil {
			gotSNI.Store(r.TLS.ServerName)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("from-https"))
	}))
	defer httpsOrigin.Close()

	cfg := config.Default()
	cfg.Mode = config.ModeMonitor
	cfg.Sites = []config.Site{{
		ID:               "coexist-lb",
		Name:             "Coexist LB Site",
		Domains:          []string{"app.example.test"},
		Upstream:         httpOrigin.URL,
		UpstreamHost:     "custom-origin.internal.local",
		UpstreamHostMode: "custom",
		LoadBalance:      "weighted_round_robin",
		ForceHTTPS:       false, // HTTP & HTTPS coexistence enabled
		Mode:             config.ModeMonitor,
		SSL:              config.SSL{BackendTLSInsecure: true},
		Upstreams: []config.UpstreamTarget{
			{URL: httpOrigin.URL, Weight: 3},
			{URL: httpsOrigin.URL, Weight: 1, Host: "tls-node-override.internal.local"},
		},
	}}
	if err := config.Validate(cfg); err != nil {
		t.Fatalf("config.Validate failed: %v", err)
	}

	alog, err := audit.New(t.TempDir(), 7, 100, false)
	if err != nil {
		t.Fatal(err)
	}
	defer alog.Close()
	rt := New(cfg, rules.New(rules.Options{}), alog)
	defer rt.Close()

	for i := 0; i < 40; i++ {
		req := httptest.NewRequest(http.MethodGet, "http://app.example.test/ping", nil)
		req.Host = "app.example.test"
		req.RemoteAddr = "198.51.100.10:40000"
		w := httptest.NewRecorder()
		rt.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("req %d failed: status=%d body=%s", i, w.Code, w.Body.String())
		}
	}

	if httpHits.Load() != 30 || httpsHits.Load() != 10 {
		t.Fatalf("expected 3:1 smooth WRR (30 http / 10 https), got http=%d https=%d", httpHits.Load(), httpsHits.Load())
	}
	if h, _ := gotHTTPHost.Load().(string); h != "custom-origin.internal.local" {
		t.Fatalf("expected site custom Host header on HTTP origin, got %q", h)
	}
	if h, _ := gotHTTPSHost.Load().(string); h != "tls-node-override.internal.local" {
		t.Fatalf("expected per-node custom Host header on HTTPS origin, got %q", h)
	}
	if sni, _ := gotSNI.Load().(string); sni != "tls-node-override.internal.local" {
		t.Fatalf("expected HTTPS TLS SNI to match custom Host, got %q", sni)
	}

	stats, ok := rt.SiteUpstreamPoolStats("coexist-lb")
	if !ok {
		t.Fatalf("expected SiteUpstreamPoolStats to exist")
	}
	if !stats.CoexistHTTPHTTPS || stats.HTTPCount != 1 || stats.HTTPSCount != 1 || stats.HealthyCount != 2 {
		t.Fatalf("unexpected pool stats: %+v", stats)
	}
}

func TestUpstreamFailoverAndBackupStandby(t *testing.T) {
	// Primary 1 starts then immediately closes to simulate dead origin
	deadPrimary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := deadPrimary.URL
	deadPrimary.Close()

	var backupHits atomic.Int64
	backupOrigin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backupHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("served-by-backup"))
	}))
	defer backupOrigin.Close()

	cfg := config.Default()
	cfg.Mode = config.ModeMonitor
	cfg.Sites = []config.Site{{
		ID:               "failover-site",
		Name:             "Failover Site",
		Domains:          []string{"failover.example.test"},
		Upstream:         deadURL,
		UpstreamHostMode: "client",
		LoadBalance:      "round_robin",
		Mode:             config.ModeMonitor,
		Upstreams: []config.UpstreamTarget{
			{URL: deadURL, Weight: 1, MaxFails: 1, FailTimeoutSec: 30},
			{URL: backupOrigin.URL, Weight: 1, Backup: true},
		},
	}}

	alog, err := audit.New(t.TempDir(), 7, 100, false)
	if err != nil {
		t.Fatal(err)
	}
	defer alog.Close()
	rt := New(cfg, rules.New(rules.Options{}), alog)
	defer rt.Close()

	for i := 0; i < 5; i++ {
		req := httptest.NewRequest(http.MethodGet, "http://failover.example.test/health", nil)
		req.Host = "failover.example.test"
		req.RemoteAddr = "203.0.113.5:50000"
		w := httptest.NewRecorder()
		rt.ServeHTTP(w, req)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "served-by-backup") {
			t.Fatalf("expected transparent failover to backup node on req %d, got status=%d body=%s", i, w.Code, w.Body.String())
		}
	}
	if backupHits.Load() != 5 {
		t.Fatalf("expected 5 backup hits, got %d", backupHits.Load())
	}

	stats, ok := rt.SiteUpstreamPoolStats("failover-site")
	if !ok || stats.Nodes[0].Healthy || !stats.Nodes[1].Healthy {
		t.Fatalf("expected dead primary tripped unhealthy and backup healthy, got %+v", stats.Nodes)
	}
}

func TestLoadBalanceAlgorithmsIPHashAndLeastConn(t *testing.T) {
	poolIP := NewUpstreamPool(config.Site{
		ID:          "ip-hash-test",
		LoadBalance: "ip_hash",
		Upstreams: []config.UpstreamTarget{
			{URL: "http://127.0.0.1:18001", Weight: 1},
			{URL: "http://127.0.0.1:18002", Weight: 1},
			{URL: "http://127.0.0.1:18003", Weight: 1},
		},
	})
	firstNode, _ := poolIP.Pick("198.51.100.77", nil)
	for i := 0; i < 20; i++ {
		n, _ := poolIP.Pick("198.51.100.77", nil)
		if n != firstNode {
			t.Fatalf("ip_hash must stick client IP to same upstream node")
		}
	}

	poolLC := NewUpstreamPool(config.Site{
		ID:          "least-conn-test",
		LoadBalance: "least_conn",
		Upstreams: []config.UpstreamTarget{
			{URL: "http://127.0.0.1:18001", Weight: 1},
			{URL: "http://127.0.0.1:18002", Weight: 1},
		},
	})
	poolLC.nodes[0].activeConns.Store(10)
	poolLC.nodes[1].activeConns.Store(2)
	picked, idx := poolLC.Pick("198.51.100.1", nil)
	if idx != 1 || picked.rawURL != "http://127.0.0.1:18002" {
		t.Fatalf("least_conn expected node 1 (2 conns), got idx=%d (%s)", idx, fmt.Sprint(picked))
	}
}
