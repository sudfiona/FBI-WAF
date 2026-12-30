package admin

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"fbiwaf/internal/config"
	"fbiwaf/internal/fusion"
)

const webhookQueueDefault = 128
const webhookSpoolMaxBytes = 256 << 20

type webhookPayload struct {
	ID          string            `json:"event_id"`
	ClientIP    string            `json:"client_ip"`
	SiteID      string            `json:"site_id"`
	Domain      string            `json:"domain"`
	TraceID     string            `json:"trace_id"`
	Verdict     string            `json:"verdict"`
	Risk        string            `json:"risk_level"`
	AttackType  string            `json:"attack_type"`
	Request     webhookRequest    `json:"request"`
	OccurredAt  int64             `json:"occurred_at"`
	BlockReason string            `json:"block_reason"`
	BlockTTLSec int64             `json:"block_ttl_sec"`
	Evidence    []webhookEvidence `json:"evidences"`
	endpoint    string
}
type webhookRequest struct {
	Method string `json:"method"`
	URI    string `json:"uri"`
}
type webhookEvidence struct {
	Source     string  `json:"source"`
	AttackType string  `json:"attack_type"`
	Confidence float64 `json:"confidence"`
	Snippet    string  `json:"snippet"`
	Reason     string  `json:"reason"`
}
type webhookStats struct {
	Delivered           uint64 `json:"delivered"`
	Failed              uint64 `json:"failed"`
	Dropped             uint64 `json:"dropped"`
	Retries             uint64 `json:"retries"`
	LastError           string `json:"last_error,omitempty"`
	Pending             int    `json:"pending"`
	FailedBacklog       int    `json:"failed_backlog"`
	QueueCapacity       int    `json:"queue_capacity"`
	FailedQueueCapacity int    `json:"failed_queue_capacity"`
	QueueWarning        string `json:"queue_warning,omitempty"`
	ACKMeaning          string `json:"ack_meaning"`
	FailedQueueDurable  bool   `json:"failed_queue_durable"`
}
type webhookFailed struct {
	Payload     webhookPayload `json:"payload"`
	Endpoint    string         `json:"endpoint"`
	NextAttempt time.Time      `json:"next_attempt"`
	acked       bool
}
type webhookSeen struct {
	Updated time.Time
	Sent    time.Time
	Risk    fusion.RiskLevel
	Verdict fusion.Verdict
}
type webhookDispatcher struct {
	s                *Server
	ctx              context.Context
	cancel           context.CancelFunc
	mu               sync.Mutex
	queue            []webhookPayload
	wake             chan struct{}
	capacity         int
	failedCapacity   int
	failedQueue      []webhookFailed
	spoolPath        string
	queueWarning     string
	spoolDurable     bool
	seen             map[string]webhookSeen
	now              func() time.Time
	wait             func(context.Context, time.Duration) bool
	closed           bool
	endpoint         string
	generation       context.Context
	generationCancel context.CancelFunc
	wg               sync.WaitGroup
	delivered        atomic.Uint64
	failed           atomic.Uint64
	dropped          atomic.Uint64
	retries          atomic.Uint64
	errMu            sync.RWMutex
	lastError        string
	transport        http.RoundTripper
	lookupIPAddr     func(context.Context, string) ([]net.IPAddr, error)
}

func webhookFromAlert(a fusion.Alert) webhookPayload {
	p := webhookPayload{ID: a.ID, ClientIP: a.ClientIP, SiteID: a.SiteID, TraceID: a.TraceID, Verdict: a.Verdict.String(), Risk: webhookRisk(a.RiskLevel), OccurredAt: a.CreatedAt.Unix(), BlockReason: redactWebhookText(a.BlockReason), BlockTTLSec: a.BlockTTLSec, Evidence: []webhookEvidence{}}
	for _, e := range a.Evidences {
		p.Evidence = append(p.Evidence, webhookEvidence{Source: webhookSource(e.Source), AttackType: e.AttackType, Confidence: e.Confidence, Snippet: redactWebhookText(e.PayloadSnippet), Reason: redactWebhookText(e.Reason)})
		if p.AttackType == "" {
			p.AttackType = e.AttackType
		}
	}
	return p
}

var webhookCredential = regexp.MustCompile(`(?i)((?:password|passwd|secret|token|api[_-]?key|authorization|cookie|credential)[\w-]*["']?\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s&,;]+)`)
var webhookAuthHeader = regexp.MustCompile(`(?im)((?:proxy-)?authorization|(?:set-)?cookie)\s*:\s*[^\r\n]+`)

func redactWebhookText(s string) string {
	s = webhookAuthHeader.ReplaceAllString(s, "${1}: [redacted]")
	return webhookCredential.ReplaceAllString(s, "${1}[redacted]")
}
func (d *webhookDispatcher) enrich(p *webhookPayload, id string) {
	if center := d.s.fusionCenter(); center != nil {
		if req, ok := center.RequestByAlert(id); ok {
			p.Request = webhookRequest{req.Method, req.URI}
			for k, v := range req.Headers {
				if strings.EqualFold(k, "Host") {
					p.Domain = v
					break
				}
			}
		}
	}
	if p.Domain == "" {
		for _, site := range d.s.rt.Config().Sites {
			if site.ID == p.SiteID && len(site.Domains) > 0 {
				p.Domain = site.Domains[0]
				break
			}
		}
	}
}
func webhookRisk(r fusion.RiskLevel) string {
	names := []string{"UNSPECIFIED", "INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
	if int(r) < 0 || int(r) >= len(names) {
		return names[0]
	}
	return names[r]
}
func webhookSource(s fusion.Source) string {
	names := []string{"UNSPECIFIED", "GATEWAY", "RULE_ENGINE", "SEMANTIC_ENGINE", "CMS_HARDEN", "BOT_CC", "RASP", "HIPS", "RESPONSE_SCAN"}
	if int(s) < 0 || int(s) >= len(names) {
		return names[0]
	}
	return names[s]
}
func webhookAccepts(c config.Webhook, verdict string) bool {
	if len(c.EventTypes) == 0 {
		return true
	}
	for _, v := range c.EventTypes {
		if v == verdict {
			return true
		}
	}
	return false
}
func (d *webhookDispatcher) clock() time.Time {
	if d.now != nil {
		return d.now()
	}
	return time.Now()
}
func (d *webhookDispatcher) pause(ctx context.Context, delay time.Duration) bool {
	if d.wait != nil {
		return d.wait(ctx, delay)
	}
	t := time.NewTimer(delay)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

func (s *Server) startWebhook() {
	ctx, cancel := context.WithCancel(context.Background())
	gctx, gcancel := context.WithCancel(ctx)
	d := &webhookDispatcher{s: s, ctx: ctx, cancel: cancel, generation: gctx, generationCancel: gcancel, wake: make(chan struct{}, 1), transport: webhookTransport{}, seen: map[string]webhookSeen{}}
	if s.path != "" {
		d.spoolPath = s.path + ".webhook-failed.json"
	}
	s.webhook = d
	d.refresh(s.rt.Config().Webhook)
	d.loadFailed()
	d.wg.Add(2)
	go d.poll()
	go d.deliver()
}

// NotifyAlert allows integrations to enqueue a detached alert snapshot without
// waiting for network IO. Periodic Center.Alerts polling remains the fallback.
func (s *Server) NotifyAlert(a fusion.Alert) {
	if s.webhook == nil {
		return
	}
	s.webhook.enqueueAlert(a)
}

func (d *webhookDispatcher) enqueueAlert(a fusion.Alert) {
	cfg := d.s.rt.Config().Webhook
	d.refresh(cfg)
	if !cfg.Enabled || !webhookAccepts(cfg, a.Verdict.String()) {
		return
	}
	p := webhookFromAlert(a)
	p.endpoint = cfg.URL
	// Context enrichment uses only the sanitized public query accessor.
	d.enrich(&p, a.ID)
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return
	}
	for _, pending := range d.failedQueue {
		if pending.Payload.ID == p.ID && pending.Payload.SiteID == p.SiteID && pending.Payload.OccurredAt == p.OccurredAt && pending.Payload.Risk == p.Risk && pending.Payload.Verdict == p.Verdict {
			return
		}
	}
	key := a.SiteID + "\x00" + a.ClientIP + "\x00" + a.ID + "\x00" + a.CreatedAt.Format(time.RFC3339Nano)
	now := d.clock()
	old, exists := d.seen[key]
	escalated := exists && (a.RiskLevel > old.Risk || a.Verdict > old.Verdict)
	if exists && !escalated && (!a.UpdatedAt.After(old.Updated) || now.Sub(old.Sent) < 5*time.Minute) {
		return
	}
	if len(d.queue) >= d.capacity {
		d.dropped.Add(1)
		d.queueWarning = "pending queue full; newest notification dropped"
		return
	}
	d.seen[key] = webhookSeen{a.UpdatedAt, now, a.RiskLevel, a.Verdict}
	for id, v := range d.seen {
		if now.Sub(v.Sent) > 24*time.Hour {
			delete(d.seen, id)
		}
	}
	if len(d.seen) > 100000 {
		for id := range d.seen {
			if id != key {
				delete(d.seen, id)
				break
			}
		}
	}
	d.queue = append(d.queue, p)
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

// Close stops discovery, cancels in-flight HTTP requests and waits for workers.
func (d *webhookDispatcher) Close() {
	if d != nil {
		d.stop()
	}
}
func (d *webhookDispatcher) stop() {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	d.closed = true
	if d.cancel != nil {
		d.cancel()
	}
	if d.generationCancel != nil {
		d.generationCancel()
	}
	d.mu.Unlock()
	d.wg.Wait()
	d.mu.Lock()
	for _, p := range d.queue {
		d.failedQueue = append(d.failedQueue, webhookFailed{Payload: p, Endpoint: p.endpoint, NextAttempt: d.clock().Add(time.Minute)})
	}
	d.queue = nil
	if len(d.failedQueue) > d.failedCapacity && d.failedCapacity > 0 {
		d.dropped.Add(uint64(len(d.failedQueue) - d.failedCapacity))
		d.failedQueue = d.failedQueue[len(d.failedQueue)-d.failedCapacity:]
		d.queueWarning = "failed queue capacity exceeded on shutdown; oldest notifications dropped"
	}
	if len(d.failedQueue) > 0 {
		d.persistFailedLocked()
	}
	d.mu.Unlock()
}
func (d *webhookDispatcher) poll() {
	defer d.wg.Done()
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-d.done():
			return
		case <-t.C:
		}
		cfg := d.s.rt.Config().Webhook
		d.refresh(cfg)
		center := d.s.fusionCenter()
		if !cfg.Enabled || center == nil {
			continue
		}
		for _, a := range center.Alerts() {
			d.enqueueAlert(a)
		}
	}
}

// refresh applies live resource limits immediately. Failed records retain the
// original destination and are never silently forwarded to a changed endpoint.
func (d *webhookDispatcher) refresh(c config.Webhook) {
	endpoint := c.URL
	if !c.Enabled {
		endpoint = ""
	}
	d.updateEndpoint(endpoint)
	d.mu.Lock()
	defer d.mu.Unlock()
	d.capacity = c.QueueCapacity
	if d.capacity <= 0 {
		d.capacity = webhookQueueDefault
	}
	d.failedCapacity = c.FailedQueueCapacity
	if d.failedCapacity <= 0 {
		d.failedCapacity = 100000
	}
	if d.seen == nil {
		d.seen = map[string]webhookSeen{}
	}
	if len(d.queue) > d.capacity {
		d.dropped.Add(uint64(len(d.queue) - d.capacity))
		d.queue = d.queue[:d.capacity]
		d.queueWarning = "pending queue resized; newest notifications dropped"
	}
	if !c.Enabled {
		d.dropped.Add(uint64(len(d.queue)))
		d.queue = nil
	}
	if len(d.failedQueue) > d.failedCapacity {
		d.dropped.Add(uint64(len(d.failedQueue) - d.failedCapacity))
		d.failedQueue = d.failedQueue[len(d.failedQueue)-d.failedCapacity:]
		d.queueWarning = "failed queue capacity exceeded; oldest notifications dropped"
		d.persistFailedLocked()
	}
}
func (d *webhookDispatcher) updateEndpoint(endpoint string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.endpoint == endpoint {
		return
	}
	// Pending snapshots belong to the destination that was active at enqueue.
	d.dropped.Add(uint64(len(d.queue)))
	d.queue = nil
	d.endpoint = endpoint
	if d.generationCancel != nil {
		d.generationCancel()
	}
	d.generation, d.generationCancel = context.WithCancel(d.ctx)
}
func (d *webhookDispatcher) flushQueue() {
	d.mu.Lock()
	d.queue = nil
	d.mu.Unlock()
}
func (d *webhookDispatcher) done() <-chan struct{} { return d.ctx.Done() }
func (d *webhookDispatcher) deliver() {
	defer d.wg.Done()
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-d.done():
			return
		case <-d.wake:
		case <-t.C:
		}
		for batch := 0; batch < 32; batch++ {
			d.mu.Lock()
			if len(d.queue) == 0 {
				d.mu.Unlock()
				break
			}
			p := d.queue[0]
			d.queue = d.queue[1:]
			d.mu.Unlock()
			d.send(p)
			if d.ctx.Err() != nil {
				return
			}
		}
		d.retryFailed()
		d.mu.Lock()
		more := len(d.queue) > 0
		d.mu.Unlock()
		if more {
			select {
			case d.wake <- struct{}{}:
			default:
			}
		}
	}
}
func (d *webhookDispatcher) send(p webhookPayload) {
	cfg := d.s.rt.Config().Webhook
	if p.endpoint != "" && p.endpoint != cfg.URL {
		d.storeFailed(p, p.endpoint)
		return
	}
	if !cfg.Enabled || !webhookAccepts(cfg, p.Verdict) {
		return
	}
	d.mu.Lock()
	generation := d.generation
	d.mu.Unlock()
	delays := []time.Duration{time.Second, 5 * time.Second, 30 * time.Second}
	body, err := json.Marshal(p)
	if err != nil {
		d.failed.Add(1)
		d.setError("webhook payload encoding failed")
		return
	}
	for attempt := 0; ; attempt++ {
		err = d.post(cfg, body)
		if err == nil {
			d.delivered.Add(1)
			d.setError("")
			return
		}
		d.setError(err.Error())
		if generation.Err() != nil {
			d.storeFailed(p, cfg.URL)
			return
		}
		if attempt >= cfg.MaxRetries || attempt >= len(delays) {
			d.failed.Add(1)
			d.storeFailed(p, cfg.URL)
			return
		}
		d.retries.Add(1)
		if !d.pause(generation, delays[attempt]) {
			d.storeFailed(p, cfg.URL)
			return
		}
	}
}

func (d *webhookDispatcher) storeFailed(p webhookPayload, endpoint string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	cap := d.failedCapacity
	if cap <= 0 {
		cap = 100000
	}
	d.failedQueue = append(d.failedQueue, webhookFailed{Payload: p, Endpoint: endpoint, NextAttempt: d.clock().Add(time.Minute)})
	if len(d.failedQueue) > cap {
		d.failedQueue = d.failedQueue[len(d.failedQueue)-cap:]
		d.dropped.Add(1)
		d.queueWarning = "failed queue capacity exceeded; oldest notification dropped"
	}
	d.persistFailedLocked()
}

// retryFailed replays at most one record per tick, preserving failed records
// until a real 2xx acknowledgement and a successful queue checkpoint. An ACK
// pending checkpoint is retained in memory and is never posted again there.
func (d *webhookDispatcher) retryFailed() {
	cfg := d.s.rt.Config().Webhook
	if !cfg.Enabled {
		return
	}
	d.mu.Lock()
	for _, r := range d.failedQueue {
		if r.acked {
			d.persistFailedLocked()
			d.mu.Unlock()
			return
		}
	}
	index := -1
	var record webhookFailed
	for i, r := range d.failedQueue {
		if r.Endpoint == cfg.URL && !r.NextAttempt.After(d.clock()) && webhookAccepts(cfg, r.Payload.Verdict) {
			index, record = i, r
			break
		}
	}
	d.mu.Unlock()
	if index < 0 {
		return
	}
	body, err := json.Marshal(record.Payload)
	if err == nil {
		d.retries.Add(1)
		err = d.post(cfg, body)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	// Concurrent configuration resizing may have removed this record.
	for i, r := range d.failedQueue {
		if r.Payload.ID == record.Payload.ID && r.Endpoint == record.Endpoint && r.NextAttempt == record.NextAttempt {
			if err == nil {
				d.delivered.Add(1)
				d.failedQueue[i].acked = true
				d.setError("")
			} else {
				d.failedQueue[i].NextAttempt = d.clock().Add(time.Minute)
				d.setError(err.Error())
			}
			d.persistFailedLocked()
			break
		}
	}
}
func (d *webhookDispatcher) persistFailedLocked() {
	d.spoolDurable = false
	if d.spoolPath == "" {
		d.queueWarning = "failed queue has no configured persistence path"
		return
	}
	if info, err := os.Lstat(d.spoolPath); err == nil && (info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular()) {
		d.queueWarning = "failed queue path is not a regular file"
		d.setError("webhook failed queue persistence failed")
		return
	}
	checkpoint := make([]webhookFailed, 0, len(d.failedQueue))
	for _, r := range d.failedQueue {
		if !r.acked {
			checkpoint = append(checkpoint, r)
		}
	}
	body, err := json.Marshal(checkpoint)
	if len(body) > webhookSpoolMaxBytes {
		err = fmt.Errorf("queue byte limit exceeded")
	}
	if err == nil {
		var file *os.File
		file, err = os.CreateTemp(filepath.Dir(d.spoolPath), ".webhook-queue-*")
		if err == nil {
			name := file.Name()
			defer os.Remove(name)
			err = file.Chmod(0600)
			if err == nil {
				_, err = file.Write(body)
			}
			if err == nil {
				err = file.Sync()
			}
			closeErr := file.Close()
			if err == nil {
				err = closeErr
			}
			if err == nil {
				err = os.Rename(name, d.spoolPath)
			}
		}
	}
	if err != nil {
		d.queueWarning = "failed queue persistence failed; current backlog is memory-only"
		d.setError("webhook failed queue persistence failed")
	} else {
		d.failedQueue = checkpoint
		d.spoolDurable = true
		if d.queueWarning == "failed queue persistence failed; current backlog is memory-only" || d.queueWarning == "failed queue has no configured persistence path" {
			d.queueWarning = ""
		}
		if runtime.GOOS == "windows" {
			d.spoolDurable = false
			d.queueWarning = "queue checkpoint saved; directory fsync unavailable on Windows, power-loss durability unconfirmed"
			return
		}
		dir, dirErr := os.Open(filepath.Dir(d.spoolPath))
		if dirErr == nil {
			dirErr = dir.Sync()
			closeErr := dir.Close()
			if dirErr == nil {
				dirErr = closeErr
			}
		}
		if dirErr != nil {
			d.spoolDurable = false
			d.queueWarning = "queue checkpoint saved; directory fsync failed, power-loss durability unconfirmed"
		}
	}
}
func (d *webhookDispatcher) loadFailed() {
	if d.spoolPath == "" {
		return
	}
	info, statErr := os.Lstat(d.spoolPath)
	if statErr == nil && (info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Size() > webhookSpoolMaxBytes) {
		d.setError("webhook failed queue exceeds byte limit or is not a regular file; recovery required")
		return
	}
	file, err := os.Open(d.spoolPath)
	if os.IsNotExist(err) {
		return
	}
	if err != nil {
		d.setError("webhook failed queue cannot be read")
		return
	}
	defer file.Close()
	var records []webhookFailed
	decoder := json.NewDecoder(io.LimitReader(file, webhookSpoolMaxBytes+1))
	start, err := decoder.Token()
	if err != nil || start != json.Delim('[') && start != nil {
		d.setError("webhook failed queue is invalid; recovery required")
		return
	}
	var overflow uint64
	if start != nil {
		for decoder.More() {
			var record webhookFailed
			if err := decoder.Decode(&record); err != nil {
				d.setError("webhook failed queue is invalid; recovery required")
				return
			}
			records = append(records, record)
			if len(records) > d.failedCapacity {
				records = records[1:]
				overflow++
			}
		}
		if _, err := decoder.Token(); err != nil {
			d.setError("webhook failed queue is invalid; recovery required")
			return
		}
	}
	if _, err := decoder.Token(); err != io.EOF {
		d.setError("webhook failed queue is invalid; recovery required")
		return
	}
	// Close the old snapshot before an overflow checkpoint replaces it; Windows
	// readers can otherwise prevent atomic replacement of an open file.
	if err := file.Close(); err != nil {
		d.setError("webhook failed queue cannot be closed")
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.failedQueue = records
	d.spoolDurable = false // An existing snapshot does not prove a prior directory fsync.
	if overflow > 0 {
		d.dropped.Add(overflow)
		d.queueWarning = "failed queue capacity exceeded on recovery; oldest notifications dropped"
		d.persistFailedLocked()
	}
}
func (d *webhookDispatcher) post(cfg config.Webhook, body []byte) error {
	if d.s != nil {
		current := d.s.rt.Config().Webhook
		if !current.Enabled || current.URL != cfg.URL {
			return fmt.Errorf("webhook configuration changed")
		}
	}
	if err := config.ValidateWebhook(cfg); err != nil {
		return fmt.Errorf("invalid webhook configuration")
	}
	u, err := url.Parse(cfg.URL)
	if err != nil {
		return fmt.Errorf("invalid URL")
	}
	d.mu.Lock()
	base := d.generation
	endpoint := d.endpoint
	d.mu.Unlock()
	if endpoint != "" && endpoint != cfg.URL {
		return fmt.Errorf("webhook endpoint changed")
	}
	ctx, cancel := context.WithTimeout(base, webhookTimeout(cfg))
	defer cancel()
	lookup := d.lookupIPAddr
	if lookup == nil {
		lookup = net.DefaultResolver.LookupIPAddr
	}
	ips, err := lookup(ctx, u.Hostname())
	if err != nil {
		return fmt.Errorf("webhook DNS lookup failed")
	}
	if len(ips) == 0 {
		return fmt.Errorf("webhook DNS returned no addresses")
	}
	allowed := make([]net.IP, len(ips))
	for i, v := range ips {
		ip := v.IP
		if !publicWebhookIP(ip) {
			return fmt.Errorf("webhook destination resolves to a non-public IP")
		}
		allowed[i] = ip
	}
	transport := d.transport
	if transport == nil {
		transport = webhookTransport{}
	}
	if wt, ok := transport.(webhookTransport); ok {
		wt.ips = allowed
		wt.host = u.Hostname()
		transport = wt
	}
	client := http.Client{Transport: transport, Timeout: webhookTimeout(cfg), CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ts := strconv.FormatInt(d.clock().Unix(), 10)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.URL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("invalid URL")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-FBIWAF-Timestamp", ts)
	req.Header.Set("X-FBIWAF-Signature", webhookRequestSignature(ts, body, cfg.Secret))
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("webhook request failed")
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}
func webhookRequestSignature(timestamp string, body []byte, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp))
	mac.Write([]byte("."))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}
func webhookTimeout(c config.Webhook) time.Duration {
	n := c.TimeoutSec
	if n <= 0 {
		n = 5
	}
	return time.Duration(n) * time.Second
}
func publicWebhookIP(ip net.IP) bool {
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsUnspecified() || a.IsMulticast() {
		return false
	}
	for _, p := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "2001:db8::/32", "2001:10::/28"} {
		if prefix, err := netip.ParsePrefix(p); err == nil && prefix.Contains(a) {
			return false
		}
	}
	return true
}

type webhookTransport struct {
	ips  []net.IP
	host string
}

func (t webhookTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	tr := &http.Transport{Proxy: nil, TLSHandshakeTimeout: 3 * time.Second, ResponseHeaderTimeout: 5 * time.Second, DisableKeepAlives: true}
	if len(t.ips) > 0 {
		ips := append([]net.IP(nil), t.ips...)
		host := t.host
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			h, port, err := net.SplitHostPort(addr)
			if err != nil || !strings.EqualFold(strings.Trim(h, "[]"), host) {
				return nil, fmt.Errorf("destination changed")
			}
			var last error
			for _, ip := range ips {
				c, e := (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if e == nil {
					return c, nil
				}
				last = e
			}
			return nil, last
		}
	}
	defer tr.CloseIdleConnections()
	return tr.RoundTrip(r)
}
func (d *webhookDispatcher) setError(s string) { d.errMu.Lock(); d.lastError = s; d.errMu.Unlock() }
func (d *webhookDispatcher) stats() webhookStats {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.errMu.RLock()
	e := d.lastError
	d.errMu.RUnlock()
	return webhookStats{Delivered: d.delivered.Load(), Failed: d.failed.Load(), Dropped: d.dropped.Load(), Retries: d.retries.Load(), LastError: e, Pending: len(d.queue), FailedBacklog: len(d.failedQueue), QueueCapacity: d.capacity, FailedQueueCapacity: d.failedCapacity, QueueWarning: d.queueWarning, FailedQueueDurable: d.spoolDurable, ACKMeaning: "delivered counts HTTP 2xx acknowledgements only; it does not assert downstream processing"}
}

func (s *Server) handleV1Webhook(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		cfg := s.rt.Config().Webhook
		configured := cfg.Secret != ""
		cfg.Secret = ""
		var st webhookStats
		if s.webhook != nil {
			s.webhook.refresh(s.rt.Config().Webhook)
			st = s.webhook.stats()
		}
		v1JSON(w, 200, "ok", map[string]any{"config": cfg, "secret_configured": configured, "status": st})
	case http.MethodPut, http.MethodPatch:
		var in struct {
			Enabled             *bool     `json:"enabled"`
			URL                 *string   `json:"url"`
			Secret              *string   `json:"secret"`
			QueueCapacity       *int      `json:"queue_capacity"`
			TimeoutSec          *int      `json:"timeout_sec"`
			MaxRetries          *int      `json:"max_retries"`
			EventTypes          *[]string `json:"event_types"`
			FailedQueueCapacity *int      `json:"failed_queue_capacity"`
		}
		if !v1Decode(w, r, &in) {
			return
		}
		var result config.Webhook
		err := s.mutate(func(c *config.Config) error {
			old := c.Webhook
			if in.Enabled != nil {
				old.Enabled = *in.Enabled
			}
			if in.URL != nil {
				old.URL = *in.URL
			}
			if in.Secret != nil && *in.Secret != "" && *in.Secret != RedactedPassword {
				old.Secret = *in.Secret
			}
			if in.QueueCapacity != nil {
				old.QueueCapacity = *in.QueueCapacity
			}
			if in.TimeoutSec != nil {
				old.TimeoutSec = *in.TimeoutSec
			}
			if in.MaxRetries != nil {
				old.MaxRetries = *in.MaxRetries
			}
			if in.EventTypes != nil {
				old.EventTypes = append([]string(nil), (*in.EventTypes)...)
			}
			if in.FailedQueueCapacity != nil {
				old.FailedQueueCapacity = *in.FailedQueueCapacity
			}
			if err := config.ValidateWebhook(old); err != nil {
				return err
			}
			c.Webhook = old
			result = old
			return nil
		})
		if err != nil {
			v1Error(w, 400, err.Error())
			return
		}
		if s.webhook != nil {
			s.webhook.refresh(result)
		}
		result.Secret = ""
		v1JSON(w, 200, "saved", result)
	default:
		v1Method(w, r, http.MethodGet, http.MethodPut, http.MethodPatch)
	}
}
