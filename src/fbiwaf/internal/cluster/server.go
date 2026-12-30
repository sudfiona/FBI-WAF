package cluster

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"time"
)

const HeartbeatPath = "/internal/cluster/v1/heartbeat"

type Server struct{ Registry *Registry }

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != HeartbeatPath {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || r.TLS.VerifiedChains == nil {
		http.Error(w, "verified mTLS certificate required", http.StatusUnauthorized)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	var in struct {
		QPS     *float64 `json:"qps"`
		P95     *int64   `json:"latency_p95_ms"`
		Samples int      `json:"latency_samples"`
	}
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(&in); err != nil {
		http.Error(w, "invalid heartbeat", http.StatusBadRequest)
		return
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		http.Error(w, "invalid heartbeat", http.StatusBadRequest)
		return
	}
	n, err := s.Registry.Heartbeat(r.TLS.PeerCertificates[0], Metrics{QPS: in.QPS, P95: in.P95, Samples: in.Samples})
	if err != nil {
		http.Error(w, "heartbeat rejected", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(n)
}

func TLSConfig(cert tls.Certificate, ca *x509.CertPool) *tls.Config {
	return &tls.Config{Certificates: []tls.Certificate{cert}, ClientCAs: ca, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS12}
}

func DefaultTTL() time.Duration { return 30 * time.Second }
