package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"fbiwaf/internal/config"
)

type hotAdminCert struct {
	certPath string
	keyPath  string
	mu       sync.RWMutex
	cert     *tls.Certificate
	certMod  time.Time
	keyMod   time.Time
	lastChk  time.Time
}

func (h *hotAdminCert) get(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	now := time.Now()
	h.mu.RLock()
	cur := h.cert
	if now.Sub(h.lastChk) < 2*time.Second {
		h.mu.RUnlock()
		return cur, nil
	}
	h.mu.RUnlock()

	h.mu.Lock()
	defer h.mu.Unlock()
	if now.Sub(h.lastChk) < 2*time.Second {
		return h.cert, nil
	}
	h.lastChk = now
	cs, errC := os.Stat(h.certPath)
	ks, errK := os.Stat(h.keyPath)
	if errC != nil || errK != nil {
		return h.cert, nil
	}
	if cs.ModTime().Equal(h.certMod) && ks.ModTime().Equal(h.keyMod) {
		return h.cert, nil
	}
	if next, err := tls.LoadX509KeyPair(h.certPath, h.keyPath); err == nil {
		h.cert = &next
		h.certMod = cs.ModTime()
		h.keyMod = ks.ModTime()
	}
	return h.cert, nil
}

// The same management listener serves the console and probe ingestion. Console
// users authenticate using Basic/Bearer; probe handlers additionally require a
// verified client certificate with a site/probe-specific SPIFFE URI SAN.
func buildAdminTLSConfig(a config.Admin, baseDir string) (*tls.Config, error) {
	if a.TLSCertFile == "" && a.TLSKeyFile == "" && a.ProbeCAFile == "" {
		return nil, nil
	}
	if a.TLSCertFile == "" || a.TLSKeyFile == "" {
		return nil, fmt.Errorf("tls_cert_file and tls_key_file are both required")
	}
	resolve := func(path string) string {
		if filepath.IsAbs(path) {
			return path
		}
		return filepath.Join(baseDir, path)
	}
	certPath := resolve(a.TLSCertFile)
	keyPath := resolve(a.TLSKeyFile)
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("load management certificate: %w", err)
	}
	cs, _ := os.Stat(certPath)
	ks, _ := os.Stat(keyPath)
	loader := &hotAdminCert{
		certPath: certPath,
		keyPath:  keyPath,
		cert:     &cert,
		lastChk:  time.Now(),
	}
	if cs != nil {
		loader.certMod = cs.ModTime()
	}
	if ks != nil {
		loader.keyMod = ks.ModTime()
	}
	c := &tls.Config{
		MinVersion:     tls.VersionTLS12,
		Certificates:   []tls.Certificate{cert},
		GetCertificate: loader.get,
	}
	if a.ProbeCAFile != "" {
		pem, err := os.ReadFile(resolve(a.ProbeCAFile))
		if err != nil {
			return nil, fmt.Errorf("load probe CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("probe CA contains no certificates")
		}
		c.ClientCAs = pool
		c.ClientAuth = tls.VerifyClientCertIfGiven
	}
	return c, nil
}
