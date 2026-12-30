package cluster

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type Client struct {
	http     *http.Client
	endpoint string
	nodeID   string
}

func NewClient(endpoint, serverName, nodeID string, cert tls.Certificate, roots *x509.CertPool, timeout time.Duration) (*Client, error) {
	host, port, splitErr := net.SplitHostPort(endpoint)
	if splitErr != nil || host == "" || port == "" || roots == nil || strings.TrimSpace(serverName) == "" {
		return nil, fmt.Errorf("invalid cluster controller TLS endpoint")
	}
	if _, err := url.Parse("https://" + endpoint); err != nil {
		return nil, fmt.Errorf("invalid cluster controller endpoint")
	}
	id, _, name, err := Identity(cert.Leaf)
	if err != nil || name != nodeID {
		return nil, fmt.Errorf("client certificate node identity mismatch")
	}
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	tlsConfig := &tls.Config{Certificates: []tls.Certificate{cert}, RootCAs: roots, ServerName: strings.TrimSpace(serverName), MinVersion: tls.VersionTLS12}
	return &Client{http: &http.Client{Transport: &http.Transport{TLSClientConfig: tlsConfig, ResponseHeaderTimeout: 5 * time.Second}, Timeout: timeout}, endpoint: endpoint, nodeID: id}, nil
}

func (c *Client) Heartbeat(ctx context.Context, m Metrics) error {
	body := struct {
		QPS     *float64 `json:"qps"`
		P95     *int64   `json:"latency_p95_ms"`
		Samples int      `json:"latency_samples"`
	}{m.QPS, m.P95, m.Samples}
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+c.endpoint+HeartbeatPath, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("heartbeat rejected: HTTP %d", resp.StatusCode)
	}
	return nil
}

func (c *Client) Close() { c.http.CloseIdleConnections() }
