package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"fbiwaf/internal/config"
)

type adminTestCertificate struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
	pair tls.Certificate
}

func issueAdminTestCertificate(t *testing.T, parent *adminTestCertificate, ca, client bool) *adminTestCertificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "management TLS test"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		BasicConstraintsValid: true, IsCA: ca, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	if ca {
		template.KeyUsage |= x509.KeyUsageCertSign
	} else if client {
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		identity, err := url.Parse("spiffe://fbiwaf/site/site-one/probe/probe-one")
		if err != nil {
			t.Fatal(err)
		}
		template.URIs = []*url.URL{identity}
	} else {
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		template.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	}
	issuer, signer := template, key
	if parent != nil {
		issuer, signer = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	pair, err := tls.X509KeyPair(certPEM, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	if err != nil {
		t.Fatal(err)
	}
	return &adminTestCertificate{cert: cert, key: key, pem: certPEM, pair: pair}
}

func adminTLSFixture(t *testing.T) (config.Admin, string, *adminTestCertificate) {
	t.Helper()
	dir := t.TempDir()
	ca := issueAdminTestCertificate(t, nil, true, false)
	server := issueAdminTestCertificate(t, ca, false, false)
	keyDER, err := x509.MarshalECPrivateKey(server.key)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"server.crt":   server.pem,
		"server.key":   pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
		"probe-ca.crt": ca.pem,
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return config.Admin{TLSCertFile: "server.crt", TLSKeyFile: "server.key", ProbeCAFile: "probe-ca.crt"}, dir, ca
}

func TestAdminTLSHandshake(t *testing.T) {
	a, dir, ca := adminTLSFixture(t)
	serverTLS, err := buildAdminTLSConfig(a, dir)
	if err != nil {
		t.Fatal(err)
	}
	if serverTLS.MinVersion != tls.VersionTLS12 {
		t.Fatalf("TLS floor = %x, want TLS 1.2", serverTLS.MinVersion)
	}
	cfg := validConfig(t)
	console := newAdminHandler(t, cfg)
	var probeCalls atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/probe-test" {
			console.ServeHTTP(w, r)
			return
		}
		probeCalls.Add(1)
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
			t.Error("trusted probe reached handler without a verified client chain")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		uris := r.TLS.PeerCertificates[0].URIs
		if len(uris) != 1 || uris[0].String() != "spiffe://fbiwaf/site/site-one/probe/probe-one" {
			t.Errorf("SPIFFE identity missing from verified peer: %v", uris)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = serverTLS
	server.StartTLS()
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	for _, tc := range []struct {
		name       string
		client     *adminTestCertificate
		path       string
		wantStatus int
		wantReject bool
	}{
		{name: "console without client certificate", path: "/", wantStatus: http.StatusOK},
		{name: "trusted SPIFFE client", client: issueAdminTestCertificate(t, ca, false, true), path: "/probe-test", wantStatus: http.StatusNoContent},
		{name: "wrong CA rejected", client: issueAdminTestCertificate(t, issueAdminTestCertificate(t, nil, true, false), false, true), path: "/probe-test", wantReject: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clientTLS := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
			if tc.client != nil {
				// Force transmission even when the advertised acceptable CA differs;
				// otherwise the client may silently omit an untrusted certificate.
				clientTLS.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &tc.client.pair, nil }
			}
			transport := &http.Transport{TLSClientConfig: clientTLS}
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
			before := probeCalls.Load()
			resp, err := client.Get(server.URL + tc.path)
			if tc.wantReject {
				if resp != nil {
					resp.Body.Close()
				}
				if err == nil || probeCalls.Load() != before {
					t.Fatalf("untrusted certificate was not rejected before HTTP: err=%v handler calls=%d", err, probeCalls.Load()-before)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != tc.wantStatus || resp.TLS == nil || !resp.TLS.HandshakeComplete || len(resp.TLS.VerifiedChains) == 0 {
				t.Fatalf("TLS request failed: status=%d TLS=%+v", resp.StatusCode, resp.TLS)
			}
		})
	}
}

func TestAdminTLSConfigurationErrors(t *testing.T) {
	a, dir, _ := adminTLSFixture(t)
	for _, tc := range []struct {
		name   string
		mutate func(*config.Admin)
		want   string
	}{
		{"missing server certificate", func(a *config.Admin) { a.TLSCertFile = "missing.crt" }, "load management certificate"},
		{"missing server key", func(a *config.Admin) { a.TLSKeyFile = "missing.key" }, "load management certificate"},
		{"missing probe CA", func(a *config.Admin) { a.ProbeCAFile = "missing-ca.crt" }, "load probe CA"},
		{"CA without TLS", func(a *config.Admin) { a.TLSCertFile = ""; a.TLSKeyFile = "" }, "both required"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := a
			tc.mutate(&candidate)
			if c, err := buildAdminTLSConfig(candidate, dir); err == nil || c != nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got config=%v err=%v, want %q", c, err, tc.want)
			}
		})
	}
	if c, err := buildAdminTLSConfig(config.Admin{}, dir); err != nil || c != nil {
		t.Fatalf("plain management listener: config=%v err=%v", c, err)
	}
	cfg := validConfig(t)
	cfg.Admin.ProbeCAFile = "probe-ca.crt"
	if err := config.Validate(cfg); err == nil || !strings.Contains(err.Error(), "admin.probe_ca_file") {
		t.Fatalf("ProbeCAFile without TLS passed config validation: %v", err)
	}
}
