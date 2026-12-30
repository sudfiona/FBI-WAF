package rpc

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
	"fbiwaf/internal/fusion"
	wafpb "fbiwaf/internal/pb"
	"fbiwaf/internal/rules"
	"fbiwaf/internal/site"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/reflection/grpc_reflection_v1"
	"google.golang.org/grpc/status"
)

func makeCert(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, isCA bool, dns, spiffe string) (tlsCert []byte, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: dns}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, BasicConstraintsValid: true, IsCA: isCA}
	if dns != "" {
		tmpl.DNSNames = []string{dns}
	}
	if spiffe != "" {
		u, _ := url.Parse(spiffe)
		tmpl.URIs = []*url.URL{u}
	}
	if isCA {
		tmpl.MaxPathLen = 1
	}
	issuer := ca
	if issuer == nil {
		issuer = tmpl
		caKey = key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	priv, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return cert, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv})
}

func setup(t *testing.T) (*site.Runtime, string, string, string, string) {
	t.Helper()
	caCertPEM, caKeyPEM := makeCert(t, nil, nil, true, "", "")
	_ = caKeyPEM
	caBlock, _ := pem.Decode(caCertPEM)
	caCert, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	// Parse the generated CA private key to sign leaf certificates.
	keyBlock, _ := pem.Decode(caKeyPEM)
	parsed, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	caKey := parsed.(*ecdsa.PrivateKey)
	serverCert, serverKey := makeCert(t, caCert, caKey, false, "localhost", "")
	clientCert, clientKey := makeCert(t, caCert, caKey, false, "", "spiffe://fbiwaf/site/site-a/probe/test")
	dir := t.TempDir()
	put := func(n string, b []byte) string {
		p := filepath.Join(dir, n)
		if err := os.WriteFile(p, b, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	ca := put("ca.pem", caCertPEM)
	sc := put("server.pem", serverCert)
	sk := put("server-key.pem", serverKey)
	cc := put("client.pem", clientCert)
	ck := put("client-key.pem", clientKey)
	otherCert, otherKey := makeCert(t, caCert, caKey, false, "", "spiffe://fbiwaf/site/site-b/probe/other")
	put("client-b.pem", otherCert)
	put("client-b-key.pem", otherKey)
	alog, err := audit.New(filepath.Join(dir, "audit"), 1, 100, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = alog.Close() })
	cfg := &config.Config{Mode: config.Mode("monitor"), Sites: []config.Site{{ID: "site-a", Name: "a", Domains: []string{"a.local"}, Upstream: "http://127.0.0.1:1", Fusion: func() *fusion.Policy { p := fusion.DefaultPolicy(); return &p }()}}}
	cfg.Sites = append(cfg.Sites, config.Site{ID: "site-b", Name: "b", Domains: []string{"b.local"}, Upstream: "http://127.0.0.1:1"})
	rt := site.New(cfg, rules.New(rules.Options{}), alog)
	otherPolicy := fusion.DefaultPolicy()
	otherPolicy.BlockThreshold = 1.2
	if err := rt.Fusion().SetPolicy("site-b", otherPolicy); err != nil {
		t.Fatal(err)
	}
	if err := rt.Fusion().Heartbeat(fusion.Probe{ID: "test", SiteID: "site-a"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rt.Close)
	return rt, sc, sk, ca, cc + "|" + ck
}
func TestMTLSServicesValidationCancellationAndWatch(t *testing.T) {
	rt, sc, sk, ca, client := setup(t)
	pair := strings.Split(client, "|")
	server, err := NewGRPCServer(rt, Config{CertFile: sc, KeyFile: sk, ClientCAFile: ca, AllowedSPIFFEIDs: []string{"spiffe://fbiwaf/site/site-a/probe/*"}})
	if err != nil {
		t.Fatal(err)
	}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go server.Serve(lis)
	defer server.Stop()
	certPEM, err := os.ReadFile(pair[0])
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := os.ReadFile(pair[1])
	if err != nil {
		t.Fatal(err)
	}
	certFile := filepath.Join(t.TempDir(), "client.pem")
	keyFile := filepath.Join(t.TempDir(), "client-key.pem")
	_ = os.WriteFile(certFile, certPEM, 0600)
	_ = os.WriteFile(keyFile, keyPEM, 0600)
	dialCtx, dialCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer dialCancel()
	conn, err := dialMTLSReady(dialCtx, strings.Replace(lis.Addr().String(), "127.0.0.1", "localhost", 1), certFile, keyFile, ca)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	policyClient := wafpb.NewPolicySyncServiceClient(conn)
	snap, err := policyClient.GetSitePolicy(context.Background(), &wafpb.GetSitePolicyReq{SiteId: "site-a"})
	if err != nil {
		t.Fatal(err)
	}
	if snap.SiteId != "site-a" || snap.Version == "" {
		t.Fatalf("snapshot=%+v", snap)
	}
	ref := wafpb.NewWafSchedulerServiceClient(conn)
	if !fromHTTP(&wafpb.HTTPContext{BodyTruncated: true}).BodyTruncated {
		t.Fatal("RPC conversion lost body_truncated")
	}
	if _, err := ref.DetectHTTP(context.Background(), &wafpb.HTTPContext{}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("validation status=%v err=%v", status.Code(err), err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	watch, err := policyClient.WatchPolicyChange(ctx, &wafpb.WatchPolicyReq{NodeId: "test"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := watch.Recv()
	if err != nil {
		t.Fatal(err)
	}
	if got.SiteId == "" {
		t.Fatalf("watch snapshot missing site identity: %+v", got)
	}
	oldVersion := got.Version
	changed := rt.Fusion().Policy("site-a")
	changed.BlockThreshold = 1.1
	if err := rt.Fusion().SetPolicy("site-a", changed); err != nil {
		t.Fatal(err)
	}
	updated, err := watch.Recv()
	if err != nil {
		t.Fatal(err)
	}
	if updated.Version == oldVersion || updated.BlockThreshold != 1.1 {
		t.Fatalf("watch did not update: %+v", updated)
	}
	cancel()
	if _, err := watch.Recv(); status.Code(err) != codes.Canceled {
		t.Fatalf("watch cancellation: %v", err)
	}
	if _, err := policyClient.GetSitePolicy(context.Background(), &wafpb.GetSitePolicyReq{SiteId: "other"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-site policy allowed: %v", err)
	}
	ack, err := wafpb.NewRaspReportServiceClient(conn).SendRASPEvent(context.Background(), &wafpb.RASPEvent{TraceId: "event-trace", SiteId: "site-a", ProbeId: "test", EventId: "event-1", RiskLevel: wafpb.RiskLevel_RISK_HIGH, HookType: "system", ClientIp: "192.0.2.5"})
	if err != nil || !ack.Ok || ack.EventId != "event-1" {
		t.Fatalf("event ACK=%+v err=%v", ack, err)
	}
	if _, err := wafpb.NewRaspReportServiceClient(conn).SendRASPEvent(context.Background(), &wafpb.RASPEvent{TraceId: "event-trace", SiteId: "other", ProbeId: "test", EventId: "event-2", RiskLevel: wafpb.RiskLevel_RISK_HIGH}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-site event allowed: %v", err)
	}
	// Reflection is registered for service discovery using standard gRPC reflection.
	reflection := grpc_reflection_v1.NewServerReflectionClient(conn)
	stream, err := reflection.ServerReflectionInfo(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(&grpc_reflection_v1.ServerReflectionRequest{MessageRequest: &grpc_reflection_v1.ServerReflectionRequest_ListServices{ListServices: ""}}); err != nil {
		t.Fatal(err)
	}
	listed, err := stream.Recv()
	if err != nil {
		t.Fatal(err)
	}
	if len(listed.GetListServicesResponse().GetService()) < 7 {
		t.Fatalf("services listed=%v", listed.GetListServicesResponse().GetService())
	}
	// A cancelled request context is respected by transport and closes the call.
	cctx, ccancel := context.WithCancel(context.Background())
	ccancel()
	_, err = ref.DetectHTTP(cctx, &wafpb.HTTPContext{SiteId: "site-a", Uri: "/", Method: "GET"})
	if err == nil {
		t.Fatal("expected cancelled call")
	}
}
