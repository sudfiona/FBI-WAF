package cluster

import (
	"crypto/x509"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Metrics contains measured local request observations. Nil values mean unavailable.
type Metrics struct {
	QPS     *float64 `json:"qps"`
	P95     *int64   `json:"latency_p95_ms"`
	Samples int      `json:"latency_samples"`
}

type Node struct {
	ID       string    `json:"id"`
	Cluster  string    `json:"cluster_id"`
	Status   string    `json:"status"`
	LastSeen time.Time `json:"last_seen"`
	Metrics  Metrics   `json:"metrics"`
}

type Registry struct {
	mu      sync.RWMutex
	cluster string
	allowed map[string]struct{}
	nodes   map[string]Node
	max     int
	ttl     time.Duration
	now     func() time.Time
	selfID  string
}

var idPart = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

func NewRegistry(clusterID string, allowed []string, max int, ttl time.Duration) (*Registry, error) {
	if !idPart.MatchString(clusterID) || max < 1 || max > 10000 || ttl < time.Second || ttl > 24*time.Hour {
		return nil, fmt.Errorf("invalid cluster registry limits or identity")
	}
	a := make(map[string]struct{}, len(allowed))
	for _, id := range allowed {
		if _, _, err := parseIdentity(id); err != nil {
			return nil, fmt.Errorf("invalid allowed node identity")
		}
		c, _, _ := parseIdentity(id)
		if c != clusterID {
			return nil, fmt.Errorf("allowed identity belongs to another cluster")
		}
		a[id] = struct{}{}
	}
	if len(a) == 0 || len(a) > max {
		return nil, fmt.Errorf("allowed node identities exceed registry capacity")
	}
	return &Registry{cluster: clusterID, allowed: a, nodes: map[string]Node{}, max: max, ttl: ttl, now: time.Now}, nil
}

func parseIdentity(raw string) (string, string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "spiffe" || u.Host != "fbiwaf" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.RawPath != "" || u.Opaque != "" {
		return "", "", fmt.Errorf("invalid identity")
	}
	p := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(p) != 4 || p[0] != "cluster" || p[2] != "node" || !idPart.MatchString(p[1]) || !idPart.MatchString(p[3]) || raw != "spiffe://fbiwaf/cluster/"+p[1]+"/node/"+p[3] {
		return "", "", fmt.Errorf("invalid identity")
	}
	return p[1], p[3], nil
}

// Identity extracts a single canonical SPIFFE identity from a verified client certificate.
func Identity(cert *x509.Certificate) (string, string, string, error) {
	if cert == nil || len(cert.URIs) != 1 {
		return "", "", "", fmt.Errorf("certificate requires one cluster SPIFFE identity")
	}
	c, n, err := parseIdentity(cert.URIs[0].String())
	if err != nil {
		return "", "", "", fmt.Errorf("invalid cluster SPIFFE identity")
	}
	return cert.URIs[0].String(), c, n, nil
}

func (r *Registry) Heartbeat(cert *x509.Certificate, m Metrics) (Node, error) {
	id, c, n, err := Identity(cert)
	if err != nil {
		return Node{}, err
	}
	if c != r.cluster {
		return Node{}, fmt.Errorf("certificate cluster mismatch")
	}
	if m.Samples < 0 || m.Samples > 1000000 || (m.QPS != nil && (*m.QPS < 0 || *m.QPS > 1e9)) || (m.P95 != nil && (*m.P95 < 0 || *m.P95 > int64((24*time.Hour).Milliseconds()))) {
		return Node{}, fmt.Errorf("invalid measured metrics")
	}
	if (m.Samples == 0) != (m.P95 == nil) {
		return Node{}, fmt.Errorf("latency sample availability mismatch")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.allowed[id]; !ok {
		return Node{}, fmt.Errorf("certificate identity is not registered")
	}
	if _, ok := r.nodes[n]; !ok && len(r.nodes) >= r.max {
		return Node{}, fmt.Errorf("node registry capacity reached")
	}
	node := Node{ID: n, Cluster: c, Status: "online", LastSeen: r.now().UTC(), Metrics: m}
	r.nodes[n] = node
	return node, nil
}

func (r *Registry) List() []Node {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now().UTC()
	out := make([]Node, 0, len(r.nodes))
	for id, n := range r.nodes {
		if now.Sub(n.LastSeen) > r.ttl {
			n.Status = "offline"
			n.Metrics = Metrics{}
			r.nodes[id] = n
		}
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (r *Registry) TTL() time.Duration { return r.ttl }

func (r *Registry) SetSelfID(id string) error {
	if id != "" && !idPart.MatchString(id) {
		return fmt.Errorf("invalid local node identity")
	}
	r.mu.Lock()
	r.selfID = id
	r.mu.Unlock()
	return nil
}

func (r *Registry) Self() (string, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.selfID, r.selfID != ""
}
