package main

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fbiwaf/internal/admin"
	"fbiwaf/internal/cluster"
	"fbiwaf/internal/config"
)

func clusterStartupFixture(t *testing.T) (*config.Config, string, *adminTestCertificate) {
	t.Helper()
	t.Setenv("FBIWAF_GRPC_LISTEN", "")
	base := t.TempDir()
	ca := issueAdminTestCertificate(t, nil, true, false)
	server := issueAdminTestCertificate(t, ca, false, false)
	writeClusterStartupPair(t, base, "server", server)
	if err := os.WriteFile(filepath.Join(base, "ca.crt"), ca.pem, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Admin.APIToken = strings.Repeat("cluster-test-token-", 3)
	cfg.Cluster = config.Cluster{
		Enabled: true, ID: "startup", Listen: clusterStartupAddress(t),
		CertFile: "server.crt", KeyFile: "server.key", ClientCAFile: "ca.crt",
		AllowedNodeIDs: []string{"spiffe://fbiwaf/cluster/startup/node/controller", "spiffe://fbiwaf/cluster/startup/node/edge"},
		MaxNodes:       2, TTLSeconds: 60,
	}
	return cfg, base, ca
}

func writeClusterStartupPair(t *testing.T, base, name string, cert *adminTestCertificate) {
	t.Helper()
	key, err := x509.MarshalECPrivateKey(cert.key)
	if err != nil {
		t.Fatal(err)
	}
	for filename, data := range map[string][]byte{
		name + ".crt": cert.pem,
		name + ".key": pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: key}),
	} {
		if err := os.WriteFile(filepath.Join(base, filename), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func clusterStartupNodeCertificate(t *testing.T, ca *adminTestCertificate, nodeID string) *adminTestCertificate {
	t.Helper()
	node := issueAdminTestCertificate(t, ca, false, true)
	identity, err := url.Parse("spiffe://fbiwaf/cluster/startup/node/" + nodeID)
	if err != nil {
		t.Fatal(err)
	}
	template := *node.cert
	template.URIs = []*url.URL{identity}
	der, err := x509.CreateCertificate(rand.Reader, &template, ca.cert, &node.key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	node.cert, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	node.pem = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	node.pair.Certificate = [][]byte{der}
	node.pair.Leaf = node.cert
	return node
}

func clusterStartupAddress(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	return addr
}

func clusterStartupClient(t *testing.T, addr string, ca, node *adminTestCertificate, nodeID string) *cluster.Client {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	client, err := cluster.NewClient(addr, "127.0.0.1", nodeID, node.pair, roots, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	return client
}

func waitClusterStartupNodes(t *testing.T, reg *cluster.Registry, count int) {
	t.Helper()
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for len(reg.List()) != count {
		select {
		case <-deadline.C:
			t.Fatalf("startup heartbeat did not reach returned registry: %+v", reg.List())
		case <-tick.C:
		}
	}
}

// Exercise the production constructor, real mTLS heartbeat, and the same admin
// attachment as main. A second heartbeat after attachment must remain visible.
func TestStartupClusterHeartbeatRegistryAndAdmin(t *testing.T) {
	for _, publishSelf := range []bool{false, true} {
		t.Run(map[bool]string{false: "listener", true: "listener_and_publisher"}[publishSelf], func(t *testing.T) {
			cfg, base, ca := clusterStartupFixture(t)
			if publishSelf {
				controllerCert := clusterStartupNodeCertificate(t, ca, "controller")
				writeClusterStartupPair(t, base, "controller", controllerCert)
				// Exercise loading the on-disk key pair through the production startup path.
				cfg.Cluster.PublisherEnabled = true
				cfg.Cluster.NodeID = "controller"
				cfg.Cluster.Endpoint, cfg.Cluster.ServerName = cfg.Cluster.Listen, "127.0.0.1"
				cfg.Cluster.NodeCertFile, cfg.Cluster.NodeKeyFile, cfg.Cluster.ServerCAFile = "controller.crt", "controller.key", "ca.crt"
			}
			stop, reg, err := startGRPCServer(cfg, nil, nil, base)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(stop)
			if reg == nil {
				t.Fatal("listener did not return its registry")
			}
			if id, hasSelf := reg.Self(); hasSelf != publishSelf || (publishSelf && id != "controller") {
				t.Fatalf("wrong startup self identity: %q, %v", id, hasSelf)
			}
			srv := admin.New(&fakeRuntime{cfg: cfg}, cfg, filepath.Join(base, "config.json"))
			t.Cleanup(srv.Close)
			srv.SetNodeRegistry(reg)
			handler := srv.Handler()
			client := clusterStartupClient(t, cfg.Cluster.Listen, ca, clusterStartupNodeCertificate(t, ca, "edge"), "edge")
			for _, qps := range []float64{2.5, 7.5} {
				p95 := int64(42)
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				err := client.Heartbeat(ctx, cluster.Metrics{QPS: &qps, P95: &p95, Samples: 3})
				cancel()
				if err != nil {
					t.Fatalf("real startup TLS heartbeat: %v", err)
				}
				count := 1
				if publishSelf {
					count++
				}
				waitClusterStartupNodes(t, reg, count)
				found := false
				for _, node := range reg.List() {
					if node.ID == "edge" && node.Metrics.QPS != nil && *node.Metrics.QPS == qps {
						found = true
					}
				}
				if !found {
					t.Fatalf("TLS heartbeat missing from returned registry: %+v", reg.List())
				}
				req := httptest.NewRequest(http.MethodGet, "/api/v1/nodes", nil)
				req.Header.Set("Authorization", "Bearer "+cfg.Admin.APIToken)
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				var body struct {
					Data struct {
						Cluster bool `json:"cluster_supported"`
						Nodes   []struct {
							ID      string   `json:"id"`
							Local   bool     `json:"local"`
							Status  string   `json:"status"`
							QPS     *float64 `json:"qps"`
							P95     *int64   `json:"latency_p95_ms"`
							Samples int      `json:"latency_samples"`
						} `json:"nodes"`
					} `json:"data"`
				}
				if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
					t.Fatal(err)
				}
				if rec.Code != http.StatusOK || !body.Data.Cluster || len(body.Data.Nodes) != 2 {
					t.Fatalf("admin did not read live registry or duplicated self: %d %s", rec.Code, rec.Body.String())
				}
				node := body.Data.Nodes[1]
				if node.ID != "edge" || node.Local || node.Status != "online" || node.QPS == nil || *node.QPS != qps || node.P95 == nil || *node.P95 != p95 || node.Samples != 3 {
					t.Fatalf("admin did not read latest TLS heartbeat: %s", rec.Body.String())
				}
			}
			stop()
			stop()
			assertClusterStartupPortReleased(t, cfg.Cluster.Listen)
		})
	}
}

func TestStartupClusterPublisherOnlyAndDisabled(t *testing.T) {
	cfg, base, ca := clusterStartupFixture(t)
	stopController, reg, err := startGRPCServer(cfg, nil, nil, base)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stopController)
	writeClusterStartupPair(t, base, "edge", clusterStartupNodeCertificate(t, ca, "edge"))
	publisher := *cfg
	publisher.Cluster.Enabled, publisher.Cluster.PublisherEnabled = false, true
	publisher.Cluster.NodeID = "edge"
	publisher.Cluster.Endpoint, publisher.Cluster.ServerName = cfg.Cluster.Listen, "127.0.0.1"
	publisher.Cluster.NodeCertFile, publisher.Cluster.NodeKeyFile, publisher.Cluster.ServerCAFile = "edge.crt", "edge.key", "ca.crt"
	publisher.Cluster.CertFile, publisher.Cluster.KeyFile, publisher.Cluster.ClientCAFile = "missing", "missing", "missing"
	stop, publisherRegistry, err := startGRPCServer(&publisher, nil, nil, base)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)
	if publisherRegistry != nil {
		t.Fatal("publisher-only startup invented a listener registry")
	}
	waitClusterStartupNodes(t, reg, 1)
	if nodes := reg.List(); nodes[0].ID != "edge" {
		t.Fatalf("publisher did not send its real TLS heartbeat: %+v", nodes)
	}
	stop()
	stop()
	publisher.Cluster.PublisherEnabled = false
	stop, disabledRegistry, err := startGRPCServer(&publisher, nil, nil, base)
	if err != nil || disabledRegistry != nil || stop == nil {
		t.Fatalf("disabled startup: registry=%v, error=%v", disabledRegistry, err)
	}
	stop()
	stop()
}

func TestClusterHeartbeatTimingHonorsTTL(t *testing.T) {
	for _, tc := range []struct {
		ttl     time.Duration
		wantInt time.Duration
		wantTO  time.Duration
	}{
		{time.Second, time.Second / 3, time.Second / 3},
		{5 * time.Second, 5 * time.Second / 3, 5 * time.Second / 3},
		{30 * time.Second, 10 * time.Second, 8 * time.Second},
		{24 * time.Hour, 8 * time.Hour, 8 * time.Second},
	} {
		interval, timeout := clusterHeartbeatTiming(tc.ttl)
		if interval != tc.wantInt || timeout != tc.wantTO {
			t.Fatalf("TTL %s: interval=%s timeout=%s, want %s/%s", tc.ttl, interval, timeout, tc.wantInt, tc.wantTO)
		}
	}
}

func assertClusterStartupPortReleased(t *testing.T, addr string) {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("startup leaked listener %s: %v", addr, err)
	}
	_ = ln.Close()
}

func TestStartupClusterFailureCleansListeners(t *testing.T) {
	for _, failure := range []string{"cluster_certificate", "publisher_certificate", "self_identity"} {
		t.Run(failure, func(t *testing.T) {
			cfg, base, _ := clusterStartupFixture(t)
			grpcAddr := clusterStartupAddress(t)
			t.Setenv("FBIWAF_GRPC_LISTEN", grpcAddr)
			t.Setenv("FBIWAF_GRPC_CERT", "server.crt")
			t.Setenv("FBIWAF_GRPC_KEY", "server.key")
			t.Setenv("FBIWAF_GRPC_CLIENT_CA", "ca.crt")
			t.Setenv("FBIWAF_GRPC_SPIFFE_IDS", "spiffe://fbiwaf/site/site-one/probe/*")
			want := "load cluster server certificate"
			if failure == "cluster_certificate" {
				cfg.Cluster.CertFile = "missing.crt"
			} else {
				cfg.Cluster.PublisherEnabled = true
				cfg.Cluster.NodeID = "controller"
				cfg.Cluster.NodeCertFile, cfg.Cluster.NodeKeyFile = "missing.crt", "missing.key"
				want = "load cluster client certificate"
				if failure == "self_identity" {
					cfg.Cluster.NodeID = "invalid/id"
					want = "invalid local node identity"
				}
			}
			stop, reg, err := startGRPCServer(cfg, nil, nil, base)
			if err == nil || !strings.Contains(err.Error(), want) || stop != nil || reg != nil {
				if stop != nil {
					stop()
				}
				t.Fatalf("failed startup should return no resources: registry=%v, error=%v", reg, err)
			}
			assertClusterStartupPortReleased(t, cfg.Cluster.Listen)
			assertClusterStartupPortReleased(t, grpcAddr)
		})
	}
}
