package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/cluster"
	"fbiwaf/internal/config"
	wafrpc "fbiwaf/internal/rpc"
	"fbiwaf/internal/site"
)

// startGRPCServer keeps the RPC transport opt-in so existing installations do
// not need certificates or a new listening port. Configuration is env-based.
func startGRPCServer(cfg *config.Config, rt *site.Runtime, alog *audit.Logger, configDir string) (func(), *cluster.Registry, error) {
	stopPolicy := startPolicySync(cfg, rt, alog, configDir)
	stopListener, err := startGRPCListener(cfg, rt, alog, configDir)
	if err != nil {
		stopPolicy()
		return nil, nil, err
	}
	stopCluster, registry, err := startCluster(cfg, rt, alog, configDir)
	if err != nil {
		stopPolicy()
		stopListener()
		return nil, nil, err
	}
	stopHeartbeat, err := startClusterHeartbeat(cfg, alog, configDir)
	if err != nil {
		stopCluster()
		stopPolicy()
		stopListener()
		return nil, nil, err
	}
	var once sync.Once
	return func() { once.Do(func() { stopHeartbeat(); stopCluster(); stopPolicy(); stopListener() }) }, registry, nil
}

func startCluster(cfg *config.Config, rt *site.Runtime, alog *audit.Logger, base string) (func(), *cluster.Registry, error) {
	c := cfg.Cluster
	if !c.Enabled {
		return func() {}, nil, nil
	}
	reg, err := cluster.NewRegistry(c.ID, c.AllowedNodeIDs, c.MaxNodes, time.Duration(c.TTLSeconds)*time.Second)
	if err != nil {
		return nil, nil, err
	}
	if c.PublisherEnabled {
		if err := reg.SetSelfID(c.NodeID); err != nil {
			return nil, nil, err
		}
	}
	cert, err := tls.LoadX509KeyPair(resolveGRPCPath(base, c.CertFile), resolveGRPCPath(base, c.KeyFile))
	if err != nil {
		return nil, nil, fmt.Errorf("load cluster server certificate: %w", err)
	}
	b, err := os.ReadFile(resolveGRPCPath(base, c.ClientCAFile))
	if err != nil {
		return nil, nil, fmt.Errorf("load cluster client CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, nil, fmt.Errorf("cluster client CA has no PEM certificates")
	}
	lsrv := &http.Server{Addr: c.Listen, Handler: &cluster.Server{Registry: reg}, TLSConfig: cluster.TLSConfig(cert, pool), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
	ln, err := net.Listen("tcp", c.Listen)
	if err != nil {
		return nil, nil, fmt.Errorf("listen cluster transport: %w", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if e := lsrv.ServeTLS(ln, "", ""); e != nil && e != http.ErrServerClosed && alog != nil {
			alog.Write(audit.Event{Msg: "cluster_listener_error"})
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = lsrv.Shutdown(ctx)
			<-done
		})
	}, reg, nil
}

func startClusterHeartbeat(cfg *config.Config, alog *audit.Logger, base string) (func(), error) {
	if cfg == nil || !cfg.Cluster.PublisherEnabled {
		return func() {}, nil
	}
	c := cfg.Cluster
	interval, requestTimeout := clusterHeartbeatTiming(time.Duration(c.TTLSeconds) * time.Second)
	clientCert, err := tls.LoadX509KeyPair(resolveGRPCPath(base, c.NodeCertFile), resolveGRPCPath(base, c.NodeKeyFile))
	if err != nil {
		return nil, fmt.Errorf("load cluster client certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(clientCert.Certificate[0])
	if err != nil {
		return nil, err
	}
	clientCert.Leaf = leaf
	id, certCluster, nodeID, err := cluster.Identity(leaf)
	if err != nil || certCluster != c.ID {
		return nil, fmt.Errorf("cluster client certificate identity mismatch")
	}
	if nodeID != c.NodeID {
		return nil, fmt.Errorf("cluster client node identity does not match configured node_id")
	}
	allowed := false
	for _, v := range c.AllowedNodeIDs {
		if v == id {
			allowed = true
		}
	}
	if !allowed {
		return nil, fmt.Errorf("cluster client identity is not in allowed_node_ids")
	}
	data, err := os.ReadFile(resolveGRPCPath(base, c.ServerCAFile))
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(data) {
		return nil, fmt.Errorf("cluster CA has no PEM certificates")
	}
	client, err := cluster.NewClient(c.Endpoint, c.ServerName, c.NodeID, clientCert, roots, requestTimeout)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		send := func() {
			metrics, err := cluster.Collect(alog, time.Now(), time.Minute)
			if err != nil {
				metrics = cluster.Metrics{}
			}
			requestCtx, cancel := context.WithTimeout(ctx, requestTimeout)
			defer cancel()
			if err := client.Heartbeat(requestCtx, metrics); err != nil {
				log.Printf("[cluster] heartbeat unavailable: %v", err)
			}
		}
		send()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				send()
			}
		}
	}()
	_ = nodeID
	return func() { cancel(); <-done; client.Close() }, nil
}

func startGRPCListener(cfg *config.Config, rt *site.Runtime, alog *audit.Logger, configDir string) (func(), error) {
	addr := strings.TrimSpace(os.Getenv("FBIWAF_GRPC_LISTEN"))
	if addr == "" {
		return func() {}, nil
	}
	cert := resolveGRPCPath(configDir, os.Getenv("FBIWAF_GRPC_CERT"))
	key := resolveGRPCPath(configDir, os.Getenv("FBIWAF_GRPC_KEY"))
	ca := resolveGRPCPath(configDir, os.Getenv("FBIWAF_GRPC_CLIENT_CA"))
	if cert == "" || key == "" || ca == "" {
		return nil, fmt.Errorf("FBIWAF_GRPC_LISTEN requires FBIWAF_GRPC_CERT, FBIWAF_GRPC_KEY and FBIWAF_GRPC_CLIENT_CA")
	}
	caPEM, err := os.ReadFile(ca)
	if err != nil {
		return nil, fmt.Errorf("read gRPC client CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("gRPC client CA has no PEM certificates")
	}
	allowed := strings.FieldsFunc(os.Getenv("FBIWAF_GRPC_SPIFFE_IDS"), func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' })
	if len(allowed) == 0 {
		return nil, fmt.Errorf("FBIWAF_GRPC_SPIFFE_IDS must list allowed client SPIFFE IDs/prefixes")
	}
	server, err := wafrpc.NewGRPCServer(rt, wafrpc.Config{Address: addr, CertFile: cert, KeyFile: key, ClientCAFile: ca, AllowedSPIFFEIDs: allowed})
	if err != nil {
		return nil, err
	}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen gRPC %s: %w", addr, err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := server.Serve(listener); err != nil && !strings.Contains(err.Error(), "closed network connection") && alog != nil {
			alog.Write(audit.Event{Msg: "grpc_server_error: " + err.Error()})
		}
	}()
	return func() {
		stopped := make(chan struct{})
		go func() { server.GracefulStop(); close(stopped) }()
		select {
		case <-stopped:
		case <-time.After(5 * time.Second):
			server.Stop()
		}
		_ = listener.Close()
		<-done
	}, nil
}

// clusterHeartbeatTiming keeps the publisher's request and retry cadence
// inside the registry TTL. A request must finish before the next TTL window;
// otherwise short, valid TTLs would deterministically report the node offline.
func clusterHeartbeatTiming(ttl time.Duration) (interval, requestTimeout time.Duration) {
	interval = ttl / 3
	if interval <= 0 {
		interval = time.Millisecond
	}
	requestTimeout = interval
	if requestTimeout > 8*time.Second {
		requestTimeout = 8 * time.Second
	}
	return interval, requestTimeout
}
func resolveGRPCPath(base, path string) string {
	path = strings.TrimSpace(path)
	if path == "" {
		return ""
	}
	if filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(base, path)
}
