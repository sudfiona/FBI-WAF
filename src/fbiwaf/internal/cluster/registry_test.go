package cluster

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func certificate(t *testing.T, ca *x509.Certificate, key *ecdsa.PrivateKey, serial int64, uri string, caKey *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	u, _ := url.Parse(uri)
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "test"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), URIs: []*url.URL{u}, BasicConstraintsValid: true, IsCA: ca == nil, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	parent := tmpl
	signer := key
	if ca != nil {
		parent = ca
		signer = caKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestThreeRealMTLSNodeHeartbeatsAndOffline(t *testing.T) {
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := certificate(t, nil, caKey, 1, "", caKey)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	ids := []string{"spiffe://fbiwaf/cluster/c1/node/n1", "spiffe://fbiwaf/cluster/c1/node/n2", "spiffe://fbiwaf/cluster/c1/node/n3"}
	reg, err := NewRegistry("c1", ids, 3, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	serverKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	serverCert := certificate(t, ca, serverKey, 2, "spiffe://fbiwaf/cluster/c1/node/controller", caKey)
	serverCert.DNSNames = []string{"controller.test"}
	serverCert.Raw = nil
	serverCert.Raw, err = x509.CreateCertificate(rand.Reader, serverCert, ca, &serverKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	serverCert, err = x509.ParseCertificate(serverCert.Raw)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(&Server{Registry: reg})
	server.TLS = TLSConfig(tlsCert(t, serverCert, serverKey), roots)
	server.TLS.ClientCAs = roots
	server.TLS.ClientAuth = tls.RequireAndVerifyClientCert
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server.Listener = listener
	server.StartTLS()
	defer server.Close()
	serverName := "controller.test"
	clientRoots := x509.NewCertPool()
	clientRoots.AddCert(ca)
	for i, id := range ids {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		c := certificate(t, ca, key, int64(10+i), id, caKey)
		pair := tlsCert(t, c, key)
		tr := &http.Transport{TLSClientConfig: &tls.Config{Certificates: []tls.Certificate{pair}, RootCAs: clientRoots, ServerName: serverName, MinVersion: tls.VersionTLS12}}
		resp, err := (&http.Client{Transport: tr}).Post(server.URL+HeartbeatPath, "application/json", strings.NewReader(`{"qps":2.5,"latency_p95_ms":17,"latency_samples":10}`))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("node %d status=%d", i, resp.StatusCode)
		}
	}
	badKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	badCert := certificate(t, ca, badKey, 20, "spiffe://fbiwaf/cluster/c1/node/other", caKey)
	badTransport := &http.Transport{TLSClientConfig: &tls.Config{Certificates: []tls.Certificate{tlsCert(t, badCert, badKey)}, RootCAs: clientRoots, ServerName: serverName, MinVersion: tls.VersionTLS12}}
	badResp, err := (&http.Client{Transport: badTransport}).Post(server.URL+HeartbeatPath, "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusForbidden {
		t.Fatalf("unknown identity status=%d", badResp.StatusCode)
	}
	capacityKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	capacityCert := certificate(t, ca, capacityKey, 21, "spiffe://fbiwaf/cluster/c1/node/n4", caKey)
	capacityTransport := &http.Transport{TLSClientConfig: &tls.Config{Certificates: []tls.Certificate{tlsCert(t, capacityCert, capacityKey)}, RootCAs: clientRoots, ServerName: serverName, MinVersion: tls.VersionTLS12}}
	capacityResp, err := (&http.Client{Transport: capacityTransport}).Post(server.URL+HeartbeatPath, "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	capacityResp.Body.Close()
	if capacityResp.StatusCode != http.StatusForbidden {
		t.Fatalf("capacity status=%d", capacityResp.StatusCode)
	}
	if got := reg.List(); len(got) != 3 {
		t.Fatalf("registered %d nodes", len(got))
	}
	time.Sleep(1100 * time.Millisecond)
	for _, n := range reg.List() {
		if n.Status != "offline" || n.Metrics.P95 != nil || n.Metrics.QPS != nil {
			t.Fatalf("stale data retained: %+v", n)
		}
	}
}

func TestRegistryRejectsWrongIdentityAndCapacity(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := certificate(t, nil, key, 1, "", key)
	r, err := NewRegistry("c1", []string{"spiffe://fbiwaf/cluster/c1/node/n1"}, 1, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	for _, uri := range []string{"spiffe://fbiwaf/cluster/c1/node/unknown", "spiffe://fbiwaf/cluster/c2/node/n1", "spiffe://fbiwaf/site/s/probe/p"} {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		c := certificate(t, ca, k, 3, uri, key)
		if _, err := r.Heartbeat(c, Metrics{}); err == nil {
			t.Fatalf("accepted identity %s", uri)
		}
	}
	if _, err := r.Heartbeat(certificate(t, ca, key, 4, "spiffe://fbiwaf/cluster/c1/node/n1", key), Metrics{}); err != nil {
		t.Fatal(err)
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	c := certificate(t, ca, k, 5, "spiffe://fbiwaf/cluster/c1/node/n2", key)
	if _, err := r.Heartbeat(c, Metrics{}); err == nil {
		t.Fatal("capacity was not enforced")
	}
}

func TestPublisherClientPerformsHeartbeatOverVerifiedMTLS(t *testing.T) {
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := certificate(t, nil, caKey, 1, "", caKey)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	serverKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	serverCert := certificate(t, ca, serverKey, 2, "spiffe://fbiwaf/cluster/c1/node/controller", caKey)
	serverCert.DNSNames = []string{"controller.test"}
	raw, err := x509.CreateCertificate(rand.Reader, serverCert, ca, &serverKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	serverCert, err = x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	reg, _ := NewRegistry("c1", []string{"spiffe://fbiwaf/cluster/c1/node/n1"}, 1, time.Minute)
	s := httptest.NewUnstartedServer(&Server{Registry: reg})
	s.TLS = TLSConfig(tlsCert(t, serverCert, serverKey), roots)
	s.Listener, _ = net.Listen("tcp", "127.0.0.1:0")
	s.StartTLS()
	defer s.Close()
	clientKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	clientCert := certificate(t, ca, clientKey, 3, "spiffe://fbiwaf/cluster/c1/node/n1", caKey)
	c, err := NewClient(strings.TrimPrefix(s.URL, "https://"), "controller.test", "n1", tlsCert(t, clientCert, clientKey), roots, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	qps := 1.25
	p95 := int64(8)
	if err := c.Heartbeat(context.Background(), Metrics{QPS: &qps, P95: &p95, Samples: 1}); err != nil {
		t.Fatal(err)
	}
	got := reg.List()
	if len(got) != 1 || got[0].ID != "n1" || got[0].Metrics.P95 == nil || *got[0].Metrics.P95 != 8 {
		t.Fatalf("heartbeat not received: %+v", got)
	}
}

func tlsCert(t *testing.T, c *x509.Certificate, k *ecdsa.PrivateKey) tls.Certificate {
	t.Helper()
	_, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{c.Raw}, PrivateKey: k, Leaf: c}
}
