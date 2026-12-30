package admin

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
	"fbiwaf/internal/rules"
	"fbiwaf/internal/site"
)

func genTestCertPair(t *testing.T, cn string) (string, string) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{cn},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})
	return string(certPEM), string(keyPEM)
}

func TestV1ConsoleCertSelfSignAndReplace(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("FBIWAF_DATA_DIR", dir)
	aud, err := audit.New(filepath.Join(dir, "audit"), 1, 100, false)
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	t.Cleanup(func() { _ = aud.Close() })

	c := config.Default()
	c.Admin.APIToken = strings.Repeat("console-cert-token-", 3)
	c.Admin.AllowPlain = true
	c.Admin.TLSCertFile = filepath.Join(dir, "certs", "console.crt")
	c.Admin.TLSKeyFile = filepath.Join(dir, "certs", "console.key")

	rt := site.New(c, rules.New(rules.Options{}), aud)
	t.Cleanup(rt.Fusion().Close)
	s := New(rt, c, filepath.Join(dir, "config.json"))
	t.Cleanup(s.Close)
	tok := c.Admin.APIToken

	// 1. Self-sign via API.
	w := requestV1(s, "POST", "/api/v1/system/console-cert/selfsign", `{"common_name":"console.local","domains":["waf.local"],"ips":["10.0.0.1"],"days":365}`, tok, nil)
	if w.Code != 200 {
		t.Fatalf("POST selfsign failed: %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"is_self_signed":true`) || !strings.Contains(w.Body.String(), `DNS:waf.local`) {
		t.Fatalf("unexpected selfsign response: %s", w.Body.String())
	}

	// 2. Reject mismatched cert/key pair with 400.
	certA, _ := genTestCertPair(t, "a.example.com")
	_, keyB := genTestCertPair(t, "b.example.com")
	badPayload, _ := json.Marshal(map[string]string{"cert_pem": certA, "key_pem": keyB})
	wBad := requestV1(s, "PUT", "/api/v1/system/console-cert", string(badPayload), tok, nil)
	if wBad.Code != 400 {
		t.Fatalf("expected 400 for mismatched cert/key, got %d: %s", wBad.Code, wBad.Body.String())
	}

	// 3. Replace with valid matched cert/key pair -> 200 and GET reflects new CN.
	certOK, keyOK := genTestCertPair(t, "custom-console.example.com")
	okPayload, _ := json.Marshal(map[string]string{"cert_pem": certOK, "key_pem": keyOK})
	wOK := requestV1(s, "PUT", "/api/v1/system/console-cert", string(okPayload), tok, nil)
	if wOK.Code != 200 {
		t.Fatalf("PUT console-cert failed: %d %s", wOK.Code, wOK.Body.String())
	}
	wGet := requestV1(s, "GET", "/api/v1/system/console-cert", "", tok, nil)
	if wGet.Code != 200 || !strings.Contains(wGet.Body.String(), "custom-console.example.com") {
		t.Fatalf("GET console-cert did not reflect replaced cert: %d %s", wGet.Code, wGet.Body.String())
	}
}
