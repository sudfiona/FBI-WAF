package acme

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestACMEObtainHTTP01AndRenew(t *testing.T) {
	caKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	var mgr *Manager
	var baseURL string

	mux := http.NewServeMux()
	mux.HandleFunc("/directory", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"newNonce":   baseURL + "/nonce",
			"newAccount": baseURL + "/acct",
			"newOrder":   baseURL + "/order",
		})
	})
	mux.HandleFunc("/nonce", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "nonce-1")
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/acct", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "nonce-2")
		w.Header().Set("Location", baseURL+"/acct/1")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"status":"valid"}`))
	})
	var authValid bool
	mux.HandleFunc("/order", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "nonce-3")
		w.Header().Set("Location", baseURL+"/order/1")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":         "pending",
			"authorizations": []string{baseURL + "/authz/1"},
			"finalize":       baseURL + "/finalize/1",
		})
	})
	mux.HandleFunc("/authz/1", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "nonce-4")
		st := "pending"
		if authValid {
			st = "valid"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": st,
			"challenges": []map[string]string{
				{"type": "http-01", "url": baseURL + "/chal/1", "token": "tok-xyz", "status": st},
			},
		})
	})
	mux.HandleFunc("/chal/1", func(w http.ResponseWriter, r *http.Request) {
		// Verify manager serves HTTP-01 challenge correctly!
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "http://waf.example.com/.well-known/acme-challenge/tok-xyz", nil)
		if !mgr.ServeHTTP01(rec, req) || rec.Code != 200 || !strings.HasPrefix(rec.Body.String(), "tok-xyz.") {
			t.Errorf("ServeHTTP01 failed: code=%d body=%q", rec.Code, rec.Body.String())
		}
		authValid = true
		w.Header().Set("Replay-Nonce", "nonce-5")
		_, _ = w.Write([]byte(`{"status":"valid"}`))
	})
	var issuedCertPEM []byte
	mux.HandleFunc("/finalize/1", func(w http.ResponseWriter, r *http.Request) {
		var jws struct {
			Payload string `json:"payload"`
		}
		_ = json.NewDecoder(r.Body).Decode(&jws)
		raw, _ := base64.RawURLEncoding.DecodeString(jws.Payload)
		var fin struct {
			CSR string `json:"csr"`
		}
		_ = json.Unmarshal(raw, &fin)
		csrDER, _ := base64.RawURLEncoding.DecodeString(fin.CSR)
		csr, err := x509.ParseCertificateRequest(csrDER)
		if err != nil {
			t.Fatalf("ParseCertificateRequest: %v", err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(42),
			Subject:      pkix.Name{CommonName: csr.Subject.CommonName},
			DNSNames:     csr.DNSNames,
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(90 * 24 * time.Hour),
		}
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, csr.PublicKey, caKey)
		issuedCertPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		w.Header().Set("Replay-Nonce", "nonce-6")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":      "valid",
			"certificate": baseURL + "/cert/1",
		})
	})
	mux.HandleFunc("/cert/1", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "nonce-7")
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		_, _ = w.Write(issuedCertPEM)
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()
	baseURL = srv.URL

	mgr = NewManager(t.TempDir(), srv.Client())
	defer mgr.Close()

	callbackCalled := false
	mgr.SetOnCertIssued(func(domain, certPath, keyPath string, applyToConsole bool) {
		callbackCalled = true
	})

	mc, err := mgr.Obtain(context.Background(), ObtainRequest{
		Domains:        []string{"waf.example.com"},
		Email:          "ops@example.com",
		DirectoryURL:   baseURL + "/directory",
		AutoRenew:      true,
		ApplyToConsole: true,
	})
	if err != nil {
		t.Fatalf("Obtain failed: %v", err)
	}
	if mc.Domain != "waf.example.com" || mc.DaysLeft < 85 || !callbackCalled {
		t.Fatalf("unexpected ManagedCert: %+v callback=%v", mc, callbackCalled)
	}
	if len(mgr.List()) != 1 {
		t.Fatalf("expected 1 managed cert, got %d", len(mgr.List()))
	}
}
