package probe

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Config struct {
	Endpoint, SiteID, ProbeID string
	// GRPCTarget selects protobuf reporting; Endpoint still supplies independent
	// heartbeat policy polling because the spec has no heartbeat RPC.
	GRPCTarget                string
	CertFile, KeyFile, CAFile string
	Runtime                   string
	Mode                      Mode
	// Remote block requires both this explicit opt-in and a fresh server grant.
	AllowRemoteBlock             bool
	QueueCapacity, MaxEventBytes int
	Timeout, HeartbeatInterval   time.Duration
	// SpoolDir is a private, process-shared directory. It is fsynced before
	// Report returns and retained for Retention (never more than 60 minutes).
	SpoolDir      string
	SpoolMaxBytes int64
	SpoolMaxCount int
	Retention     time.Duration
}
type Stats struct {
	Queued, Delivered, Failed, Dropped uint64
	Pending                            int
	InFlight                           int
}
type packet struct {
	route   string
	body    []byte
	id      string
	created int64
	size    int64
}
type Client struct {
	cfg                                Config
	http                               *http.Client
	queue                              chan packet
	mu                                 sync.RWMutex
	closed                             bool
	done                               chan struct{}
	cancel                             context.CancelFunc
	queued, delivered, failed, dropped atomic.Uint64
	grantUntil                         atomic.Int64
	remoteOff                          atomic.Bool
	spool                              *spool
	attempts                           map[string]int
	nextTry                            map[string]time.Time
	inFlight                           atomic.Int64
	grpc                               *grpcTransport
}

func New(cfg Config) (*Client, error) {
	if !identifier.MatchString(cfg.SiteID) || !identifier.MatchString(cfg.ProbeID) {
		return nil, errors.New("probe: site and probe IDs must match [A-Za-z0-9_.-]{1,64}")
	}
	u, e := url.Parse(cfg.Endpoint)
	if e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.RawPath != "" || (u.Path != "" && u.Path != "/" && u.Path != "/api/v1") {
		return nil, errors.New("probe: endpoint must be an HTTPS origin or HTTPS /api/v1 URL")
	}
	cfg.Endpoint = strings.TrimRight(cfg.Endpoint, "/")
	if !strings.HasSuffix(cfg.Endpoint, "/api/v1") {
		cfg.Endpoint += "/api/v1"
	}
	if cfg.Mode == "" {
		cfg.Mode = Observe
	}
	if cfg.Runtime == "" {
		cfg.Runtime = "go-explicit-hooks"
	}
	if len(cfg.Runtime) > 32 {
		return nil, errors.New("probe: runtime exceeds 32 bytes")
	}
	if cfg.Mode != Observe && cfg.Mode != Block {
		return nil, errors.New("probe: mode must be observe or block")
	}
	if cfg.QueueCapacity == 0 {
		cfg.QueueCapacity = 256
	}
	if cfg.QueueCapacity < 1 || cfg.QueueCapacity > 4096 {
		return nil, errors.New("probe: queue capacity must be 1-4096")
	}
	if cfg.MaxEventBytes == 0 {
		cfg.MaxEventBytes = 8192
	}
	if cfg.MaxEventBytes < 512 || cfg.MaxEventBytes > 65536 {
		return nil, errors.New("probe: max event bytes must be 512-65536")
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 3 * time.Second
	}
	if cfg.Timeout < time.Millisecond || cfg.Timeout > 30*time.Second {
		return nil, errors.New("probe: timeout must be 1ms-30s")
	}
	if cfg.HeartbeatInterval == 0 {
		cfg.HeartbeatInterval = 30 * time.Second
	}
	if cfg.HeartbeatInterval < time.Second || cfg.HeartbeatInterval > 60*time.Second {
		return nil, errors.New("probe: heartbeat interval must be 1-60s")
	}
	if cfg.Retention == 0 {
		cfg.Retention = 60 * time.Minute
	}
	if cfg.Retention < time.Second || cfg.Retention > 60*time.Minute {
		return nil, errors.New("probe: retention must be 1s-60m")
	}
	if cfg.SpoolMaxBytes == 0 {
		cfg.SpoolMaxBytes = 64 << 20
	}
	if cfg.SpoolMaxBytes < int64(cfg.MaxEventBytes) || cfg.SpoolMaxBytes > 1<<30 {
		return nil, errors.New("probe: spool byte cap is invalid")
	}
	if cfg.SpoolMaxCount == 0 {
		cfg.SpoolMaxCount = 10000
	}
	if cfg.SpoolMaxCount < 1 || cfg.SpoolMaxCount > 100000 {
		return nil, errors.New("probe: spool count cap is invalid")
	}
	if cfg.SpoolDir == "" {
		base, err := os.UserCacheDir()
		if err != nil {
			return nil, err
		}
		cfg.SpoolDir = filepath.Join(base, "fbiwaf-probes", cfg.SiteID+"-"+cfg.ProbeID)
	}
	tc, e := clientTLS(cfg)
	if e != nil {
		return nil, e
	}
	tr := &http.Transport{TLSClientConfig: tc, DialContext: (&net.Dialer{Timeout: cfg.Timeout}).DialContext, TLSHandshakeTimeout: cfg.Timeout, ResponseHeaderTimeout: cfg.Timeout, IdleConnTimeout: 30 * time.Second, MaxIdleConns: 2, MaxIdleConnsPerHost: 2, MaxConnsPerHost: 2, MaxResponseHeaderBytes: 16384}
	ctx, cancel := context.WithCancel(context.Background())
	sp, e := openSpool(cfg)
	if e != nil {
		cancel()
		return nil, e
	}
	c := &Client{cfg: cfg, http: &http.Client{Transport: tr, Timeout: cfg.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("probe: redirects forbidden") }}, queue: make(chan packet, cfg.QueueCapacity), done: make(chan struct{}), cancel: cancel, spool: sp, attempts: make(map[string]int), nextTry: make(map[string]time.Time)}
	if cfg.GRPCTarget != "" {
		c.grpc, e = newGRPCTransport(cfg, tc)
		if e != nil {
			unlockSpool(sp.lock)
			cancel()
			return nil, e
		}
	}
	go c.run(ctx)
	return c, nil
}

func clientTLS(cfg Config) (*tls.Config, error) {
	if cfg.CertFile == "" || cfg.KeyFile == "" || cfg.CAFile == "" {
		return nil, errors.New("probe: certificate, key and CA are required")
	}
	cert, e := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if e != nil {
		return nil, errors.New("probe: cannot load client certificate/key")
	}
	leaf, e := x509.ParseCertificate(cert.Certificate[0])
	if e != nil {
		return nil, errors.New("probe: invalid client certificate")
	}
	expected := "spiffe://fbiwaf/site/" + cfg.SiteID + "/probe/" + cfg.ProbeID
	found := false
	for _, u := range leaf.URIs {
		if u.Scheme == "spiffe" && u.Host == "fbiwaf" {
			if u.String() != expected {
				return nil, errors.New("probe: conflicting certificate identity")
			}
			found = true
		}
	}
	if !found || time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
		return nil, errors.New("probe: missing SPIFFE identity or expired/not-yet-valid certificate")
	}
	pem, e := os.ReadFile(cfg.CAFile)
	if e != nil {
		return nil, errors.New("probe: cannot read CA")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("probe: CA has no certificates")
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}, RootCAs: pool}, nil
}

// Report commits to the bounded disk spool before returning. It performs no
// network I/O. Disk errors and queue limits are returned to the caller.
func (c *Client) Report(e Event) error {
	if c.remoteOff.Load() {
		c.dropped.Add(1)
		return nil
	}
	if !tracePattern.MatchString(e.TraceID) || e.RiskLevel < Info || e.RiskLevel > Critical || len(e.HookType) > 128 || len(e.EventType) > 128 || len(e.Path) > 4096 || len(e.Statement) > 65536 || len(e.Runtime) > 32 || len(e.ProcessName) > 256 || len(e.AppPID) > 32 || (e.AppPID != "" && !digitsOnly(e.AppPID)) {
		return errors.New("probe: invalid event")
	}
	if e.ClientIP != "" && net.ParseIP(e.ClientIP) == nil {
		return errors.New("probe: invalid event IP")
	}
	route := "/rasp/events"
	if e.EventType != "" {
		route = "/hips/events"
		e.IsMirrorTraffic = true
		e.ActionBlocked = false
	}
	if e.EventType == "" && e.HookType == "" {
		return errors.New("probe: hook or event type required")
	}
	if e.EventID == "" {
		e.EventID = newTrace("evt-")
	}
	if !identifier.MatchString(e.EventID) {
		return errors.New("probe: invalid event ID")
	}
	if e.OccurredAt == 0 {
		e.OccurredAt = time.Now().Unix()
	}
	when := time.Unix(e.OccurredAt, 0)
	retention := c.cfg.Retention
	if retention == 0 {
		retention = time.Hour
	}
	now := time.Now()
	if now.Sub(when) > retention {
		return ErrEventExpired
	}
	// A future timestamp may become valid after clock correction or time passes.
	if when.After(now.Add(2 * time.Minute)) {
		return errors.New("probe: event timestamp outside retention window")
	}
	e.ProbeID = c.cfg.ProbeID
	e.SiteID = c.cfg.SiteID
	if e.Runtime == "" {
		e.Runtime = c.cfg.Runtime
	}
	if e.ClientIP == "" {
		e.IsMirrorTraffic = true
	}
	// Observe mode must remain observe in the asynchronous policy center too.
	if !c.canBlock() {
		e.IsMirrorTraffic = true
		e.ActionBlocked = false
	}
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if len(b) > c.cfg.MaxEventBytes {
		c.dropped.Add(1)
		return ErrTooLarge
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.closed {
		return ErrClosed
	}
	p := packet{route: route, body: b, id: e.EventID, created: e.OccurredAt}
	if c.spool != nil {
		if err := c.spool.add(p); err != nil {
			c.dropped.Add(1)
			return err
		}
	}
	c.queued.Add(1)
	select {
	case c.queue <- p:
	default:
		if c.spool == nil {
			c.dropped.Add(1)
			return ErrQueueFull
		}
	}
	return nil
}
func digitsOnly(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
func (c *Client) canBlock() bool {
	return !c.remoteOff.Load() && c.cfg.Mode == Block && (!c.cfg.AllowRemoteBlock || time.Now().UnixNano() < c.grantUntil.Load())
}
func (c *Client) Stats() Stats {
	pending := len(c.queue)
	var dropped uint64
	if c.spool != nil {
		items, d := c.spool.snapshot()
		pending = len(items)
		dropped = d
	}
	return Stats{Queued: c.queued.Load(), Delivered: c.delivered.Load(), Failed: c.failed.Load(), Dropped: c.dropped.Load() + dropped, Pending: pending, InFlight: int(c.inFlight.Load())}
}

func (c *Client) run(ctx context.Context) {
	defer close(c.done)
	defer c.http.CloseIdleConnections()
	if c.grpc != nil {
		defer c.grpc.close()
	}
	hbDone := make(chan struct{})
	go func() { defer close(hbDone); c.heartbeatLoop(ctx) }()
	defer func() { c.cancel(); <-hbDone; unlockSpool(c.spool.lock) }()
	retry := time.NewTicker(200 * time.Millisecond)
	defer retry.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-c.queue:
			if !ok {
				c.flush(ctx)
				return
			}
			if items, _ := c.spool.snapshot(); len(items) >= 50 {
				c.flush(ctx)
			}
		case <-retry.C:
			c.flush(ctx)
		}
	}
}
func (c *Client) heartbeatLoop(ctx context.Context) {
	c.heartbeat(ctx)
	t := time.NewTicker(c.cfg.HeartbeatInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.heartbeat(ctx)
		}
	}
}
func (c *Client) flush(ctx context.Context) {
	if c.remoteOff.Load() {
		return
	}
	if c.spool == nil {
		return
	}
	now := time.Now()
	items, _ := c.spool.snapshot()
	batch := make([]packet, 0, 50)
	for _, p := range items {
		if len(batch) > 0 && p.route != batch[0].route {
			break
		}
		created := time.Unix(p.created, 0)
		if now.Sub(created) >= c.cfg.Retention {
			if c.spool.remove(p.id) == nil {
				c.dropped.Add(1)
			}
			delete(c.attempts, p.id)
			delete(c.nextTry, p.id)
			continue
		}
		if due := c.nextTry[p.id]; !due.IsZero() && now.Before(due) {
			continue
		}
		candidate := append(append([]packet(nil), batch...), p)
		encoded, _ := marshalBatch(candidate)
		if len(encoded) > 900<<10 {
			if len(batch) == 0 {
				_ = c.spool.remove(p.id)
				c.dropped.Add(1)
			}
			break
		}
		batch = candidate
		if len(batch) == 50 {
			break
		}
	}
	if len(batch) == 0 {
		return
	}
	c.inFlight.Store(int64(len(batch)))
	accepted, retryAfter, err := c.postBatch(ctx, batch)
	c.inFlight.Store(0)
	for _, p := range batch {
		if accepted[p.id] {
			if c.spool.remove(p.id) == nil {
				c.delivered.Add(1)
			}
			delete(c.attempts, p.id)
			delete(c.nextTry, p.id)
			continue
		}
		c.failed.Add(1)
		attempt := c.attempts[p.id] + 1
		c.attempts[p.id] = min(attempt, 8)
		delay := retryAfter
		if delay <= 0 {
			maxDelay := time.Duration(1<<min(attempt-1, 6)) * time.Second
			delay = time.Duration(rand.Int63n(int64(maxDelay) + 1))
		}
		if delay > 60*time.Second {
			delay = 60 * time.Second
		}
		c.nextTry[p.id] = now.Add(delay)
	}
	_ = err // Unaccepted members remain durable; Stats.Failed records attempts.
}
func (c *Client) heartbeat(ctx context.Context) {
	b, _ := json.Marshal(map[string]string{"id": c.cfg.ProbeID, "site_id": c.cfg.SiteID, "runtime": c.cfg.Runtime, "version": "1"})
	data, e := c.post(ctx, "/rasp/heartbeat", b)
	if e != nil {
		c.grantUntil.Store(0)
		// The run loop cancels in-flight heartbeats during normal Close.
		// Shutdown is not a failed report; deadlines and live transport/HTTP
		// failures still count. A canceled poll must always revoke its grant.
		if !errors.Is(e, context.Canceled) {
			c.failed.Add(1)
		}
		return
	}
	var ack struct {
		Code int `json:"code"`
		Data struct {
			ID           string `json:"id"`
			SiteID       string `json:"site_id"`
			BlockEnabled bool   `json:"block_enabled"`
			Mode         string `json:"mode"`
		} `json:"data"`
	}
	if json.Unmarshal(data, &ack) != nil || ack.Code != 200 || ack.Data.ID != c.cfg.ProbeID || ack.Data.SiteID != c.cfg.SiteID {
		c.grantUntil.Store(0)
		return
	}
	if ack.Data.Mode == "off" {
		c.remoteOff.Store(true)
		c.grantUntil.Store(0)
		return
	}
	c.remoteOff.Store(false)
	if !ack.Data.BlockEnabled {
		c.grantUntil.Store(0)
		return
	}
	c.grantUntil.Store(time.Now().Add(min(2*c.cfg.HeartbeatInterval, 90*time.Second)).UnixNano())
}
func (c *Client) postEvent(ctx context.Context, p packet) (bool, time.Duration, error) {
	data, err := c.postWithHeaders(ctx, p.route, p.body)
	if err != nil {
		var re *reportError
		if errors.As(err, &re) {
			return false, re.retryAfter, err
		}
		return false, 0, err
	}
	var ack struct {
		Code int `json:"code"`
		Data struct {
			EventID  string `json:"event_id"`
			Accepted bool   `json:"accepted"`
		} `json:"data"`
	}
	if json.Unmarshal(data, &ack) != nil || ack.Code != 200 || ack.Data.EventID != p.id || !ack.Data.Accepted {
		return false, 0, errors.New("probe: event acknowledgement mismatch")
	}
	return true, 0, nil
}
func (c *Client) postBatch(ctx context.Context, packets []packet) (map[string]bool, time.Duration, error) {
	accepted := make(map[string]bool)
	if c.grpc != nil {
		for _, p := range packets {
			rpcCtx, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
			err := c.grpc.send(rpcCtx, p)
			cancel()
			if err != nil {
				return accepted, 0, err
			}
			accepted[p.id] = true
		}
		return accepted, 0, nil
	}
	if len(packets) == 1 {
		ok, delay, err := c.postEvent(ctx, packets[0])
		if ok {
			accepted[packets[0].id] = true
		}
		return accepted, delay, err
	}
	body, _ := marshalBatch(packets)
	path := "/hips/events/batch"
	if packets[0].route == "/rasp/events" {
		path = "/rasp/events/batch"
	}
	resp, err := c.do(ctx, path, body)
	if err != nil {
		return accepted, 0, err
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16385))
	resp.Body.Close()
	if err != nil || len(data) > 16384 {
		return accepted, 0, errors.New("probe: invalid or oversized response")
	}
	var ack struct {
		Code int `json:"code"`
		Data struct {
			AcceptedEventIDs []string `json:"accepted_event_ids"`
		} `json:"data"`
	}
	valid := json.Unmarshal(data, &ack) == nil && ack.Code == 200
	if valid {
		known := make(map[string]bool, len(packets))
		for _, p := range packets {
			known[p.id] = true
		}
		for _, id := range ack.Data.AcceptedEventIDs {
			if known[id] {
				accepted[id] = true
			}
		}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return accepted, parseRetryAfter(resp.Header.Get("Retry-After"), time.Now()), errors.New("probe: batch report HTTP status rejected")
	}
	if !valid {
		return accepted, 0, errors.New("probe: batch acknowledgement invalid")
	}
	return accepted, 0, nil
}
func marshalBatch(packets []packet) ([]byte, error) {
	events := make([]json.RawMessage, 0, len(packets))
	for _, p := range packets {
		events = append(events, p.body)
	}
	return json.Marshal(struct {
		Events []json.RawMessage `json:"events"`
	}{events})
}
func (c *Client) post(ctx context.Context, path string, b []byte) ([]byte, error) {
	return c.postWithHeaders(ctx, path, b)
}
func (c *Client) postWithHeaders(ctx context.Context, path string, b []byte) ([]byte, error) {
	resp, e := c.do(ctx, path, b)
	if e != nil {
		return nil, e
	}
	defer resp.Body.Close()
	body, e := io.ReadAll(io.LimitReader(resp.Body, 16385))
	if e != nil || len(body) > 16384 {
		if errors.Is(e, context.Canceled) {
			return nil, errors.Join(errors.New("probe: invalid or oversized response"), context.Canceled)
		}
		return nil, errors.New("probe: invalid or oversized response")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &reportError{retryAfter: parseRetryAfter(resp.Header.Get("Retry-After"), time.Now())}
	}
	return body, nil
}
func (c *Client) do(ctx context.Context, path string, b []byte) (*http.Response, error) {
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.Endpoint+path, bytes.NewReader(b))
	if e != nil {
		return nil, errors.New("probe: cannot create report")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, e := c.http.Do(req)
	if e != nil {
		// Preserve only the cancellation category, never the transport error's
		// potentially credential-bearing URL or server diagnostic text.
		if errors.Is(e, context.Canceled) {
			return nil, errors.Join(errors.New("probe: HTTPS report failed"), context.Canceled)
		}
		return nil, errors.New("probe: HTTPS report failed")
	}
	return resp, nil
}

type reportError struct{ retryAfter time.Duration }

func (*reportError) Error() string { return "probe: report HTTP status rejected" }
func parseRetryAfter(value string, now time.Time) time.Duration {
	var d time.Duration
	if n, e := strconv.ParseInt(value, 10, 64); e == nil && n > 0 {
		if n > 60 {
			n = 60
		}
		d = time.Duration(n) * time.Second
	} else if at, e := http.ParseTime(value); e == nil {
		d = at.Sub(now)
	}
	if d < 0 {
		return 0
	}
	return min(d, 60*time.Second)
}

// Close stops acceptance and makes one final flush. Unacknowledged events stay
// on disk for restart; ctx bounds outstanding I/O. Calls must be serialized.
func (c *Client) Close(ctx context.Context) error {
	c.mu.Lock()
	if !c.closed {
		c.closed = true
		close(c.queue)
	}
	c.mu.Unlock()
	select {
	case <-c.done:
		c.cancel()
		return nil
	case <-ctx.Done():
		c.cancel()
		<-c.done
		return ctx.Err()
	}
}
