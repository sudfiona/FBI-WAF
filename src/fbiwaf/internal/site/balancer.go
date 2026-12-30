package site

import (
	"crypto/tls"
	"encoding/json"
	"hash/fnv"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"fbiwaf/internal/config"
)

// UpstreamNodeStatus is the live runtime telemetry for one origin server in a site pool.
type UpstreamNodeStatus struct {
	URL              string `json:"url"`
	Scheme           string `json:"scheme"`
	Address          string `json:"address"`
	Port             string `json:"port"`
	Host             string `json:"host,omitempty"`
	Weight           int    `json:"weight"`
	Backup           bool   `json:"backup"`
	Enabled          bool   `json:"enabled"`
	Healthy          bool   `json:"healthy"`
	ActiveConns      int64  `json:"active_conns"`
	TotalRequests    int64  `json:"total_requests"`
	FailedRequests   int64  `json:"failed_requests"`
	ConsecutiveFails int64  `json:"consecutive_fails"`
	MaxFails         int    `json:"max_fails"`
	FailTimeoutSec   int    `json:"fail_timeout_sec"`
	LastLatencyMs    int64  `json:"last_latency_ms"`
	LastError        string `json:"last_error,omitempty"`
}

// UpstreamPoolStats summarizes a site's multi-upstream load balancer pool.
type UpstreamPoolStats struct {
	SiteID           string               `json:"site_id"`
	Algorithm        string               `json:"load_balance"`
	UpstreamHost     string               `json:"upstream_host"`
	UpstreamHostMode string               `json:"upstream_host_mode"`
	ForceHTTPS       bool                 `json:"force_https"`
	HTTPCount        int                  `json:"http_count"`
	HTTPSCount       int                  `json:"https_count"`
	CoexistHTTPHTTPS bool                 `json:"coexist_http_https"`
	HealthyCount     int                  `json:"healthy_count"`
	TotalCount       int                  `json:"total_count"`
	Nodes            []UpstreamNodeStatus `json:"nodes"`
}

type upstreamNode struct {
	rawURL         string
	u              *url.URL
	basePath       string
	weight         int
	curWeight      int // protected by pool.mu (Nginx Smooth WRR)
	hostOverride   string
	backup         bool
	enabled        bool
	maxFails       int
	failTimeout    time.Duration
	transport      *http.Transport

	activeConns      atomic.Int64
	totalRequests    atomic.Int64
	failedRequests   atomic.Int64
	consecutiveFails atomic.Int64
	unhealthyUntil   atomic.Int64 // unix nano
	lastLatencyMs    atomic.Int64

	errMu   sync.RWMutex
	lastErr string
}

// UpstreamPool manages a site's multi-port, mixed HTTP/HTTPS backend servers
// with Smooth WRR / RR / IP-Hash / Least-Conn / Weighted-Random load balancing,
// custom upstream Host + TLS SNI, and passive health-check failover.
type UpstreamPool struct {
	siteID           string
	algorithm        string
	upstreamHost     string
	upstreamHostMode string
	forceHTTPS       bool
	nodes            []*upstreamNode

	mu    sync.Mutex
	rrSeq atomic.Uint64
}

func normalizeLBAlgorithm(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "weighted_round_robin", "wrr":
		return "weighted_round_robin"
	case "round_robin", "rr":
		return "round_robin"
	case "ip_hash":
		return "ip_hash"
	case "least_conn":
		return "least_conn"
	case "random":
		return "random"
	default:
		return "weighted_round_robin"
	}
}

func normalizeHostMode(mode, customHost string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "client":
		return "client"
	case "custom":
		return "custom"
	case "upstream":
		if strings.TrimSpace(customHost) != "" {
			return "custom"
		}
		return "upstream"
	default:
		if strings.TrimSpace(customHost) != "" {
			return "custom"
		}
		return "upstream"
	}
}

func buildUpstreamTransport(insecure bool, sniHost string) *http.Transport {
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
		Control:   tcpControl,
	}
	cpus := runtime.NumCPU()
	if cpus < 1 {
		cpus = 1
	}
	maxIdle := cpus * 1024
	if maxIdle < 2048 {
		maxIdle = 2048
	}
	if maxIdle > 32768 {
		maxIdle = 32768
	}
	maxPerHost := cpus * 256
	if maxPerHost < 512 {
		maxPerHost = 512
	}
	if maxPerHost > 8192 {
		maxPerHost = 8192
	}
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: insecure,
	}
	if sni := extractHostnameOnly(sniHost); sni != "" && net.ParseIP(sni) == nil {
		tlsCfg.ServerName = sni
	}
	return &http.Transport{
		DialContext:           dialer.DialContext,
		MaxIdleConns:          maxIdle,
		MaxIdleConnsPerHost:   maxPerHost,
		MaxConnsPerHost:       0,
		ReadBufferSize:        128 << 10,
		WriteBufferSize:       128 << 10,
		IdleConnTimeout:       120 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig:       tlsCfg,
		ForceAttemptHTTP2:     true,
		DisableCompression:    false,
	}
}

func extractHostnameOnly(hostport string) string {
	h := strings.TrimSpace(hostport)
	if h == "" {
		return ""
	}
	if hp, _, err := net.SplitHostPort(h); err == nil {
		return strings.Trim(hp, "[]")
	}
	return strings.Trim(h, "[]")
}

// NewUpstreamPool constructs a live load-balanced pool from a Site configuration.
func NewUpstreamPool(s config.Site) *UpstreamPool {
	targets := config.EffectiveUpstreams(s)
	algo := normalizeLBAlgorithm(s.LoadBalance)
	siteHost := strings.TrimSpace(s.UpstreamHost)
	hostMode := normalizeHostMode(s.UpstreamHostMode, siteHost)

	// Share default transport across nodes that have identical TLS settings to maximize keep-alive reuse.
	transportBySNI := map[string]*http.Transport{}
	getTransport := func(sni string) *http.Transport {
		key := strings.ToLower(sni)
		if tr, ok := transportBySNI[key]; ok {
			return tr
		}
		tr := buildUpstreamTransport(s.SSL.BackendTLSInsecure, sni)
		transportBySNI[key] = tr
		return tr
	}

	nodes := make([]*upstreamNode, 0, len(targets))
	for _, t := range targets {
		u, err := url.Parse(strings.TrimSpace(t.URL))
		if err != nil || u.Host == "" {
			continue
		}
		w := t.Weight
		if w <= 0 {
			w = 1
		}
		mf := t.MaxFails
		if mf <= 0 {
			mf = 3
		}
		ft := t.FailTimeoutSec
		if ft <= 0 {
			ft = 30
		}
		nodeHost := strings.TrimSpace(t.Host)
		effectiveSNI := ""
		if strings.EqualFold(u.Scheme, "https") {
			if nodeHost != "" {
				effectiveSNI = nodeHost
			} else if siteHost != "" {
				effectiveSNI = siteHost
			}
		}
		nodes = append(nodes, &upstreamNode{
			rawURL:       strings.TrimSpace(t.URL),
			u:            u,
			basePath:     strings.TrimSuffix(u.Path, "/"),
			weight:       w,
			hostOverride: nodeHost,
			backup:       t.Backup,
			enabled:      t.IsEnabled(),
			maxFails:     mf,
			failTimeout:  time.Duration(ft) * time.Second,
			transport:    getTransport(effectiveSNI),
		})
	}
	return &UpstreamPool{
		siteID:           s.ID,
		algorithm:        algo,
		upstreamHost:     siteHost,
		upstreamHostMode: hostMode,
		forceHTTPS:       s.ForceHTTPS,
		nodes:            nodes,
	}
}

func (n *upstreamNode) isHealthy(now time.Time) bool {
	if !n.enabled {
		return false
	}
	until := n.unhealthyUntil.Load()
	return until == 0 || now.UnixNano() >= until
}

func (n *upstreamNode) markSuccess(latency time.Duration) {
	n.consecutiveFails.Store(0)
	n.unhealthyUntil.Store(0)
	n.lastLatencyMs.Store(latency.Milliseconds())
	n.errMu.Lock()
	n.lastErr = ""
	n.errMu.Unlock()
}

func (n *upstreamNode) markFailure(err error, now time.Time) {
	n.failedRequests.Add(1)
	fails := n.consecutiveFails.Add(1)
	if int(fails) >= n.maxFails {
		n.unhealthyUntil.Store(now.Add(n.failTimeout).UnixNano())
	}
	if err != nil {
		n.errMu.Lock()
		n.lastErr = err.Error()
		n.errMu.Unlock()
	}
}

// ResolveHost returns the HTTP Host header value to send to the selected upstream node.
func (p *UpstreamPool) ResolveHost(node *upstreamNode, clientHost string) string {
	if node != nil && node.hostOverride != "" {
		return node.hostOverride
	}
	if p.upstreamHost != "" {
		return p.upstreamHost
	}
	if p.upstreamHostMode == "client" && strings.TrimSpace(clientHost) != "" {
		return strings.TrimSpace(clientHost)
	}
	if node != nil && node.u != nil {
		return node.u.Host
	}
	return clientHost
}

// Len returns total configured nodes in the pool.
func (p *UpstreamPool) Len() int {
	if p == nil {
		return 0
	}
	return len(p.nodes)
}

// PrimaryURL returns the first node's URL for legacy callers.
func (p *UpstreamPool) PrimaryURL() *url.URL {
	if p == nil || len(p.nodes) == 0 {
		return nil
	}
	return p.nodes[0].u
}

// Pick selects the next backend node according to the configured load-balancing
// algorithm, health state, primary/backup tiering, and excluded retry indices.
func (p *UpstreamPool) Pick(clientIP string, exclude map[int]bool) (*upstreamNode, int) {
	if p == nil || len(p.nodes) == 0 {
		return nil, -1
	}
	now := time.Now()
	var primaryHealthy, backupHealthy, fallbackEnabled []int
	for i, n := range p.nodes {
		if !n.enabled || exclude[i] {
			continue
		}
		fallbackEnabled = append(fallbackEnabled, i)
		if n.isHealthy(now) {
			if n.backup {
				backupHealthy = append(backupHealthy, i)
			} else {
				primaryHealthy = append(primaryHealthy, i)
			}
		}
	}
	candidates := primaryHealthy
	if len(candidates) == 0 {
		candidates = backupHealthy
	}
	if len(candidates) == 0 {
		// All enabled nodes tripped: gracefully probe the one with fewest consecutive fails.
		candidates = fallbackEnabled
	}
	if len(candidates) == 0 {
		return nil, -1
	}
	if len(candidates) == 1 {
		idx := candidates[0]
		return p.nodes[idx], idx
	}

	switch p.algorithm {
	case "round_robin":
		pos := int(p.rrSeq.Add(1)-1) % len(candidates)
		idx := candidates[pos]
		return p.nodes[idx], idx

	case "ip_hash":
		h := fnv.New32a()
		_, _ = h.Write([]byte(clientIP))
		pos := int(h.Sum32()) % len(candidates)
		idx := candidates[pos]
		return p.nodes[idx], idx

	case "least_conn":
		bestIdx := candidates[0]
		bestConns := p.nodes[bestIdx].activeConns.Load()
		bestWeight := p.nodes[bestIdx].weight
		for _, idx := range candidates[1:] {
			c := p.nodes[idx].activeConns.Load()
			w := p.nodes[idx].weight
			if c < bestConns || (c == bestConns && w > bestWeight) {
				bestIdx = idx
				bestConns = c
				bestWeight = w
			}
		}
		return p.nodes[bestIdx], bestIdx

	case "random":
		totalW := 0
		for _, idx := range candidates {
			totalW += p.nodes[idx].weight
		}
		if totalW <= 0 {
			idx := candidates[rand.IntN(len(candidates))]
			return p.nodes[idx], idx
		}
		r := rand.IntN(totalW)
		for _, idx := range candidates {
			r -= p.nodes[idx].weight
			if r < 0 {
				return p.nodes[idx], idx
			}
		}
		idx := candidates[0]
		return p.nodes[idx], idx

	default: // weighted_round_robin (Nginx Smooth Weighted Round Robin)
		p.mu.Lock()
		defer p.mu.Unlock()
		totalW := 0
		bestIdx := candidates[0]
		for _, idx := range candidates {
			n := p.nodes[idx]
			n.curWeight += n.weight
			totalW += n.weight
			if n.curWeight > p.nodes[bestIdx].curWeight {
				bestIdx = idx
			}
		}
		p.nodes[bestIdx].curWeight -= totalW
		return p.nodes[bestIdx], bestIdx
	}
}

// CloseIdleConnections releases idle keep-alive sockets across all distinct transports in the pool.
func (p *UpstreamPool) CloseIdleConnections() {
	if p == nil {
		return
	}
	seen := make(map[*http.Transport]bool, len(p.nodes))
	for _, n := range p.nodes {
		if n != nil && n.transport != nil && !seen[n.transport] {
			seen[n.transport] = true
			n.transport.CloseIdleConnections()
		}
	}
}

// Stats snapshots live node health, protocol mix, and traffic counters.
func (p *UpstreamPool) Stats() UpstreamPoolStats {
	now := time.Now()
	st := UpstreamPoolStats{
		SiteID:           p.siteID,
		Algorithm:        p.algorithm,
		UpstreamHost:     p.upstreamHost,
		UpstreamHostMode: p.upstreamHostMode,
		ForceHTTPS:       p.forceHTTPS,
		TotalCount:       len(p.nodes),
		Nodes:            make([]UpstreamNodeStatus, 0, len(p.nodes)),
	}
	for _, n := range p.nodes {
		scheme := strings.ToLower(n.u.Scheme)
		if scheme == "https" {
			st.HTTPSCount++
		} else {
			st.HTTPCount++
		}
		port := n.u.Port()
		if port == "" {
			if scheme == "https" {
				port = "443"
			} else {
				port = "80"
			}
		}
		healthy := n.isHealthy(now)
		if healthy {
			st.HealthyCount++
		}
		n.errMu.RLock()
		lastErr := n.lastErr
		n.errMu.RUnlock()
		effHost := n.hostOverride
		if effHost == "" {
			effHost = p.upstreamHost
		}
		st.Nodes = append(st.Nodes, UpstreamNodeStatus{
			URL:              n.rawURL,
			Scheme:           scheme,
			Address:          n.u.Host,
			Port:             port,
			Host:             effHost,
			Weight:           n.weight,
			Backup:           n.backup,
			Enabled:          n.enabled,
			Healthy:          healthy,
			ActiveConns:      n.activeConns.Load(),
			TotalRequests:    n.totalRequests.Load(),
			FailedRequests:   n.failedRequests.Load(),
			ConsecutiveFails: n.consecutiveFails.Load(),
			MaxFails:         n.maxFails,
			FailTimeoutSec:   int(n.failTimeout / time.Second),
			LastLatencyMs:    n.lastLatencyMs.Load(),
			LastError:        lastErr,
		})
	}
	st.CoexistHTTPHTTPS = st.HTTPCount > 0 && st.HTTPSCount > 0
	return st
}

// SiteUpstreamPoolStats returns live load-balancer health & traffic counters for a site.
func (r *Runtime) SiteUpstreamPoolStats(siteID string) (UpstreamPoolStats, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, s := range r.sites {
		if s.Cfg.ID == siteID && s.pool != nil {
			return s.pool.Stats(), true
		}
	}
	return UpstreamPoolStats{}, false
}

// SiteUpstreamPoolStatsJSON returns JSON-encoded live pool stats so admin handlers
// can read runtime load-balancer telemetry without creating an import cycle.
func (r *Runtime) SiteUpstreamPoolStatsJSON(siteID string) ([]byte, bool) {
	st, ok := r.SiteUpstreamPoolStats(siteID)
	if !ok {
		return nil, false
	}
	b, err := json.Marshal(st)
	if err != nil {
		return nil, false
	}
	return b, true
}
