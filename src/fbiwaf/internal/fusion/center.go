package fusion

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Options struct {
	BanCapacity     int
	AlertCapacity   int
	SampleCapacity  int
	RequestCapacity int
	EventQueueSize  int
	BanCooldown     time.Duration
	AlertTTL        time.Duration
	FeedbackTTL     time.Duration
	FeedbackDir     string
	Now             func() time.Time
}

type Ban struct {
	SiteID    string    `json:"site_id"`
	IP        string    `json:"ip"`
	Reason    string    `json:"reason"`
	TraceID   string    `json:"trace_id"`
	Manual    bool      `json:"manual"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

type Alert struct {
	ID       string `json:"id"`
	ClientIP string `json:"client_ip"`
	// TenantID never follows subsequent site configuration changes.
	TenantID string `json:"tenant_id"`
	// captureTraceID links a request alert to its retained capture. Async events
	// intentionally have no capture, even if their wire trace later collides.
	captureTraceID string `json:"-"`
	FinalVerdict
	Count         int64     `json:"count"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
	FalsePositive bool      `json:"false_positive"`
	Status        string    `json:"status,omitempty"`
	Note          string    `json:"note,omitempty"`
}

type Event struct {
	EventID         string    `json:"event_id,omitempty"`
	OccurredAt      time.Time `json:"occurred_at,omitempty"`
	ProbeID         string    `json:"probe_id,omitempty"`
	AppPID          int       `json:"app_pid,omitempty"`
	Runtime         string    `json:"runtime,omitempty"`
	ProcessName     string    `json:"process_name,omitempty"`
	TraceID         string    `json:"trace_id"`
	SiteID          string    `json:"site_id"`
	ClientIP        string    `json:"client_ip"`
	Source          Source    `json:"source"`
	RiskLevel       RiskLevel `json:"risk_level"`
	HookType        string    `json:"hook_type,omitempty"`
	EventType       string    `json:"event_type,omitempty"`
	Statement       string    `json:"statement,omitempty"`
	StackTrace      string    `json:"stack_trace,omitempty"`
	Path            string    `json:"path,omitempty"`
	IsMirrorTraffic bool      `json:"is_mirror_traffic"`
	ActionBlocked   bool      `json:"action_blocked"`
}

type EventOutcome struct {
	Accepted bool   `json:"accepted"`
	Banned   bool   `json:"banned"`
	Reason   string `json:"reason"`
	AlertID  string `json:"alert_id,omitempty"`
}

type Sample struct {
	ID          string      `json:"id"`
	AlertID     string      `json:"alert_id,omitempty"`
	Context     HTTPContext `json:"context"`
	Label       string      `json:"label"`
	AttackType  string      `json:"attack_type,omitempty"`
	Origin      string      `json:"origin"`
	Split       string      `json:"split"`
	CreatedAt   time.Time   `json:"created_at"`
	Fingerprint string      `json:"-"`
	Operator    string      `json:"operator,omitempty"`
	Remark      string      `json:"remark,omitempty"`
}

type Center struct {
	mu                  sync.RWMutex
	feedbackMu          sync.Mutex // serialize analyst commits without blocking detection on disk IO
	policyMu            sync.Mutex // serialize policy commits; never hold mu during filesystem IO
	policyStore         *policyStore
	policyStoreErr      error
	opts                Options
	policies            map[string]Policy
	policyRevisions     map[string]uint64
	policyPublished     map[string]policyRecord
	policyConfigSites   []string
	remotePolicies      map[string]remotePolicyState
	policySequence      uint64
	previous            map[string]Policy
	bans                map[string]Ban
	cooldowns           map[string]time.Time
	alerts              map[string]Alert
	requests            map[string]HTTPContext
	requestFingerprints map[string]string
	requestOrder        []string
	samples             []Sample
	allows              map[string]time.Time
	detectors           map[Source]*module
	probes              map[string]Probe
	overloaded          atomic.Bool
	eventIDs            map[string]time.Time
	eventRates          map[string]eventRate
	eventSampled        atomic.Uint64
	eventRejected       atomic.Uint64
	queue               chan Event
	stop                chan struct{}
	done                chan struct{}
	closeOnce           sync.Once
	closed              bool
	sequence            uint64
	feedbackErr         error
	feedbackWriteErr    error
	feedbackSyncErr     error
}

func NewCenter(o Options) *Center {
	if o.BanCapacity <= 0 {
		o.BanCapacity = 10000
	}
	if o.AlertCapacity <= 0 {
		o.AlertCapacity = 10000
	}
	if o.SampleCapacity <= 0 {
		o.SampleCapacity = 1000
	}
	if o.RequestCapacity <= 0 {
		o.RequestCapacity = 1000
	}
	if o.EventQueueSize <= 0 {
		o.EventQueueSize = 256
	}
	if o.BanCooldown <= 0 {
		o.BanCooldown = 5 * time.Minute
	}
	if o.AlertTTL <= 0 {
		o.AlertTTL = 10 * time.Minute
	}
	if o.FeedbackTTL <= 0 {
		o.FeedbackTTL = 7 * 24 * time.Hour
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	c := &Center{opts: o, policies: map[string]Policy{}, previous: map[string]Policy{}, bans: map[string]Ban{}, cooldowns: map[string]time.Time{}, alerts: map[string]Alert{}, requests: map[string]HTTPContext{}, requestFingerprints: map[string]string{}, allows: map[string]time.Time{}, detectors: map[Source]*module{}, probes: map[string]Probe{}, queue: make(chan Event, o.EventQueueSize), stop: make(chan struct{}), done: make(chan struct{})}
	if o.FeedbackDir != "" {
		c.feedbackErr = c.loadFeedback()
	}
	go c.runEvents()
	return c
}

// Close stops the event consumer. SubmitEvent rejects new events afterwards.
func (c *Center) Close() {
	c.closeOnce.Do(func() { c.mu.Lock(); c.closed = true; close(c.stop); c.mu.Unlock(); <-c.done })
}
func (c *Center) runEvents() {
	defer close(c.done)
	for {
		select {
		case e := <-c.queue:
			c.ReportEvent(e)
		case <-c.stop:
			return
		}
	}
}

func (c *Center) SetPolicy(siteID string, p Policy) error {
	return c.SetPolicies(map[string]Policy{siteID: p})
}

// Policy returns a private cached snapshot; connectivity loss needs no special
// branch. Empty-site policy is the global fallback.
func (c *Center) Policy(siteID string) Policy {
	c.mu.RLock()
	defer c.mu.RUnlock()
	p := c.policyLocked(siteID).Clone()
	if c.policyStaleLocked(siteID) {
		p.ObserveOnly = true
	}
	return p
}
func (c *Center) policyLocked(siteID string) Policy {
	if p, ok := c.policies[siteID]; ok {
		return p
	}
	if p, ok := c.policies[""]; ok {
		return p
	}
	return DefaultPolicy()
}
func (c *Center) RollbackPolicy(siteID string) bool {
	c.policyMu.Lock()
	defer c.policyMu.Unlock()
	c.mu.RLock()
	old, ok := c.previous[siteID]
	c.mu.RUnlock()
	if !ok {
		return false
	}
	return c.setPolicies(map[string]Policy{siteID: old}, false) == nil
}

func banKey(siteID, ip string) string { return siteID + "\x00" + ip }
func canonicalIP(raw string) (string, error) {
	a, e := netip.ParseAddr(raw)
	if e != nil {
		return "", e
	}
	if a.Zone() != "" {
		return "", fmt.Errorf("scoped client IP not allowed")
	}
	return a.Unmap().String(), nil
}

func (c *Center) pruneLocked(now time.Time) {
	for k, b := range c.bans {
		if !b.ExpiresAt.IsZero() && !now.Before(b.ExpiresAt) {
			delete(c.bans, k)
		}
	}
	for k, t := range c.cooldowns {
		if !now.Before(t) {
			delete(c.cooldowns, k)
		}
	}
	for k, t := range c.allows {
		if !now.Before(t) {
			delete(c.allows, k)
		}
	}
}

// AddManualBan can create a global ban (empty siteID). Manual entries never
// consume automatic capacity. A zero TTL is permanent, never automatic.
func (c *Center) AddManualBan(siteID, ip string, ttl time.Duration, reason string) error {
	ip, err := canonicalIP(ip)
	if err != nil {
		return err
	}
	if ttl < 0 {
		return fmt.Errorf("negative ban TTL")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.opts.Now()
	c.pruneLocked(now)
	k := banKey(siteID, ip)
	if _, exists := c.bans[k]; !exists && len(c.bans) >= c.opts.BanCapacity+c.opts.AlertCapacity {
		return fmt.Errorf("blacklist capacity reached")
	}
	b := Ban{SiteID: siteID, IP: ip, Reason: reason, Manual: true, CreatedAt: now}
	if ttl > 0 {
		b.ExpiresAt = now.Add(ttl)
	}
	c.bans[k] = b
	return nil
}
func (c *Center) Unban(siteID, ip string) bool {
	ip, e := canonicalIP(ip)
	if e != nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	k := banKey(siteID, ip)
	_, ok := c.bans[k]
	delete(c.bans, k)
	delete(c.cooldowns, k)
	return ok
}
func (c *Center) Bans() []Ban {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneLocked(c.opts.Now())
	out := make([]Ban, 0, len(c.bans))
	for _, b := range c.bans {
		out = append(out, b)
	}
	sort.Slice(out, func(i, j int) bool { return banKey(out[i].SiteID, out[i].IP) < banKey(out[j].SiteID, out[j].IP) })
	return out
}

func (c *Center) autoBanLocked(req HTTPContext, p Policy, reason string) (bool, string) {
	if p.ObserveOnly || req.IsMirrorTraffic || p.AutoBanTTLSec == 0 {
		return false, "automatic ban disabled"
	}
	ip, e := canonicalIP(req.ClientIP)
	if e != nil {
		return false, "invalid client IP"
	}
	if whitelist(req, p) {
		return false, "whitelist matched"
	}
	now := c.opts.Now()
	c.pruneLocked(now)
	k := banKey(req.SiteID, ip)
	if _, ok := c.bans[banKey("", ip)]; ok {
		return false, "already banned"
	}
	if existing, ok := c.bans[k]; ok {
		if existing.Manual {
			return false, "manual ban preserved"
		}
		// Repeated high-risk events refresh a site-scoped automatic ban without
		// resetting its original creation time or emitting a duplicate alert.
		existing.ExpiresAt = now.Add(time.Duration(p.AutoBanTTLSec) * time.Second)
		existing.Reason = reason
		if req.TraceID != "" {
			existing.TraceID = req.TraceID
		}
		c.bans[k] = existing
		c.cooldowns[k] = now.Add(c.opts.BanCooldown)
		return false, "ban TTL refreshed"
	}
	if now.Before(c.cooldowns[k]) {
		return false, "ban cooldown"
	}
	n := 0
	for _, b := range c.bans {
		if !b.Manual {
			n++
		}
	}
	if n >= c.opts.BanCapacity {
		return false, "automatic blacklist capacity reached"
	}
	c.bans[k] = Ban{SiteID: req.SiteID, IP: ip, TraceID: req.TraceID, Reason: reason, CreatedAt: now, ExpiresAt: now.Add(time.Duration(p.AutoBanTTLSec) * time.Second)}
	c.cooldowns[k] = now.Add(c.opts.BanCooldown)
	return true, "temporary blacklist added"
}

func (c *Center) Detect(ctx context.Context, req HTTPContext, results []Result) FinalVerdict {
	return c.DetectWithPolicy(ctx, req, c.Policy(req.SiteID), results)
}

// DetectWithPolicy permits a gateway to capture exactly one policy snapshot
// before evaluating modules. The complete snapshot is validated before use.
func (c *Center) DetectWithPolicy(ctx context.Context, req HTTPContext, p Policy, results []Result) FinalVerdict {
	if ctx == nil {
		ctx = context.Background()
	}
	if p.Validate() != nil {
		return Merge(req, p, nil)
	}
	p = p.Clone()
	if c.PolicyStale(req.SiteID) {
		p.ObserveOnly = true
	}
	if whitelist(req, p) {
		return Merge(req, p, nil)
	}
	c.mu.Lock()
	c.pruneLocked(c.opts.Now())
	ip, _ := canonicalIP(req.ClientIP)
	b, hit := c.bans[banKey("", ip)]
	if !hit {
		b, hit = c.bans[banKey(req.SiteID, ip)]
	}
	allowed := c.opts.Now().Before(c.allows[requestFingerprint(req)])
	c.mu.Unlock()
	if allowed {
		return FinalVerdict{TraceID: req.TraceID, SiteID: req.SiteID, Verdict: Allow, RiskLevel: RiskInfo, BlockReason: "temporary sample allow rule", Evidences: []Evidence{}}
	}
	if hit {
		f := enforceMode(req, p, FinalVerdict{TraceID: req.TraceID, SiteID: req.SiteID, Verdict: Block, RiskLevel: RiskCritical, BlockReason: "emergency blacklist: " + b.Reason, Evidences: []Evidence{}})
		c.record(req, f)
		return f
	}
	modulePolicy := p.Clone()
	preliminary := Merge(req, p, results)
	if p.DecisionProfile != "normalized-v1" && preliminary.Verdict == Block && preliminary.BlockReason == "high confidence single module attack" {
		modulePolicy.EnableSemantic = false
	}
	more, diagnostics := c.detectModules(ctx, req, modulePolicy)
	all := make([]Result, 0, len(results)+len(more))
	all = append(all, results...)
	all = append(all, more...)
	f := Merge(req, p, all)
	f.Diagnostics = append(f.Diagnostics, diagnostics...)
	if c.PolicyStale(req.SiteID) {
		f.Diagnostics = append(f.Diagnostics, "policy_stale")
	}
	if p.DecisionProfile != "normalized-v1" && f.Verdict == Block && f.BlockTTLSec > 0 {
		c.mu.Lock()
		_, why := c.autoBanLocked(req, p, f.BlockReason)
		c.mu.Unlock()
		f.Diagnostics = append(f.Diagnostics, why)
	}
	c.record(req, f)
	return f
}

// CommitFinalBan is invoked by the normalized gateway only after the final
// decision has been durably acknowledged. Detection/RPC alone has no ban effect.
func (c *Center) CommitFinalBan(req HTTPContext, p Policy, f FinalVerdict) (bool, string) {
	if p.DecisionProfile != "normalized-v1" || p.Validate() != nil || f.Verdict != Block || f.BlockTTLSec <= 0 || f.TraceID != req.TraceID || f.SiteID != req.SiteID {
		return false, "no committed automatic ban"
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.policyStaleLocked(req.SiteID) {
		return false, "policy stale"
	}
	return c.autoBanLocked(req, p, f.BlockReason)
}

func (c *Center) SubmitEvent(e Event) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return false
	}
	if c.eventRejectionLocked(e, c.opts.Now()) != "" {
		return false
	}
	if c.eventRates == nil {
		c.eventRates = make(map[string]eventRate)
	}
	now := c.opts.Now().Unix()
	rate := c.eventRates[e.SiteID]
	if rate.Second != now {
		rate = eventRate{Second: now}
	}
	rate.Seen++
	if len(c.eventRates) >= c.opts.BanCapacity {
		for site, bucket := range c.eventRates {
			if bucket.Second != now {
				delete(c.eventRates, site)
			}
		}
		if _, ok := c.eventRates[e.SiteID]; !ok && len(c.eventRates) >= c.opts.BanCapacity {
			c.eventRejected.Add(1)
			return false
		}
	}
	c.eventRates[e.SiteID] = rate
	// Retain the first 200 and at most 20 sampled overflow events per second.
	if rate.Seen > 200 && ((rate.Seen-200)%10 != 0 || rate.Seen > 400) {
		c.eventSampled.Add(1)
		return true // deliberate sampling is acknowledged; clients must not retry
	}
	select {
	case c.queue <- e:
		return true
	default:
		c.eventRejected.Add(1)
		return false
	}
}

// ReportEvent processes an already authenticated probe event independently of
// the HTTP request. Transport identity/mTLS verification belongs to the caller.
func (c *Center) ReportEvent(e Event) EventOutcome {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.opts.Now()
	if reason := c.eventRejectionLocked(e, now); reason != "" {
		return EventOutcome{Reason: reason}
	}
	p := c.policyLocked(e.SiteID)
	if c.policyStaleLocked(e.SiteID) {
		p.ObserveOnly = true
	}
	probe, registered := c.probes[e.ProbeID]
	if registered && probe.Mode == "off" {
		return EventOutcome{Accepted: true, Reason: "probe mode off"}
	}
	if !p.Enabled(e.Source) {
		return EventOutcome{Reason: "module disabled"}
	}
	req := HTTPContext{TraceID: e.TraceID, SiteID: e.SiteID, ClientIP: e.ClientIP, RawPath: e.Path, IsMirrorTraffic: e.IsMirrorTraffic}
	reason := e.HookType
	if reason == "" {
		reason = e.EventType
	}
	f := FinalVerdict{TraceID: e.TraceID, SiteID: e.SiteID, Verdict: Observe, RiskLevel: e.RiskLevel, BlockReason: "RASP/HIPS hit: " + reason, Evidences: []Evidence{{Source: e.Source, AttackType: reason, Confidence: 1, PayloadSnippet: e.Statement, Reason: e.Path, Extra: map[string]string{"stack_trace": e.StackTrace}}}}
	if c.duplicateEventLocked(e, now) {
		return EventOutcome{Accepted: true, Reason: "duplicate event ignored"}
	}
	out := EventOutcome{Accepted: true, Reason: "alert recorded"}
	if e.RiskLevel >= RiskHigh && p.DecisionProfile != "normalized-v1" {
		out.Banned, out.Reason = c.autoBanLocked(req, p, f.BlockReason)
	}
	if out.Banned {
		f.Verdict = Block
		f.BlockTTLSec = p.AutoBanTTLSec
	}
	f.Diagnostics = append(f.Diagnostics, out.Reason)
	// Aggregate asynchronous events by site and client, not by a synthetic
	// reason trace: different clients must never share an alert identity.
	alertReq := req
	alertReq.TraceID = "event:" + strings.TrimSpace(req.ClientIP)
	if alertReq.TraceID == "event:" {
		alertReq.TraceID = "event:unknown"
	}
	out.AlertID = c.alertLocked(alertReq, f)
	return out
}

func (c *Center) record(req HTTPContext, f FinalVerdict) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.requestScopeMatchesLocked(req) {
		return
	}
	k := banKey(req.SiteID, req.TraceID)
	if _, ok := c.requests[k]; !ok {
		c.requestOrder = append(c.requestOrder, k)
	}
	c.requestFingerprints[k] = requestFingerprint(req)
	req = cloneContext(req)
	if len(req.RawBody) > 65536 {
		req.RawBody = req.RawBody[:65536]
		req.BodyTruncated = true
	}
	c.requests[k] = req
	for len(c.requestOrder) > c.opts.RequestCapacity {
		old := c.requestOrder[0]
		c.requestOrder = c.requestOrder[1:]
		delete(c.requests, old)
		delete(c.requestFingerprints, old)
	}
	if f.Verdict != Allow {
		c.alertLocked(req, f)
	}
}

// RecordResponse appends response-side evidence to the trace aggregate without
// re-running request enforcement, changing its verdict, or applying a ban.
func (c *Center) RecordResponse(req HTTPContext, evidences []Evidence, diagnostic string) string {
	if req.TraceID == "" || req.SiteID == "" || (len(evidences) == 0 && diagnostic == "") {
		return ""
	}
	alertKey := banKey(req.SiteID, req.TraceID)
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.requestScopeMatchesLocked(req) {
		return ""
	}
	requestKey := banKey(req.SiteID, req.TraceID)
	if _, ok := c.requests[requestKey]; !ok {
		c.requestFingerprints[requestKey] = requestFingerprint(req)
		c.requests[requestKey] = sanitizeSample(req)
		c.requestOrder = append(c.requestOrder, requestKey)
		for len(c.requestOrder) > c.opts.RequestCapacity {
			old := c.requestOrder[0]
			c.requestOrder = c.requestOrder[1:]
			delete(c.requests, old)
			delete(c.requestFingerprints, old)
		}
	}
	a, ok := c.alerts[alertKey]
	if !ok {
		if len(c.alerts) >= c.opts.AlertCapacity {
			var oldest string
			var stamp time.Time
			for k, v := range c.alerts {
				if oldest == "" || v.UpdatedAt.Before(stamp) {
					oldest, stamp = k, v.UpdatedAt
				}
			}
			delete(c.alerts, oldest)
		}
		c.sequence++
		a = Alert{ID: fmt.Sprintf("fusion-%d", c.sequence), ClientIP: req.ClientIP, TenantID: req.TenantID, captureTraceID: req.TraceID, FinalVerdict: FinalVerdict{TraceID: req.TraceID, SiteID: req.SiteID, Verdict: Allow, RiskLevel: RiskInfo, Evidences: []Evidence{}, BlockReason: "request allowed"}, CreatedAt: c.opts.Now(), Count: 1}
	}
	seen := map[string]bool{}
	for _, e := range a.Evidences {
		seen[fmt.Sprintf("%d:%s:%s", e.Source, e.AttackType, e.PayloadSnippet)] = true
	}
	for _, e := range evidences {
		if !finite(e.Confidence) || e.Confidence < 0 || e.Confidence > 1 {
			continue
		}
		e.Source = ModuleResponseScan
		k := fmt.Sprintf("%d:%s:%s", e.Source, e.AttackType, e.PayloadSnippet)
		if !seen[k] && len(a.Evidences) < 128 {
			seen[k] = true
			a.Evidences = append(a.Evidences, cloneEvidence(e))
		}
	}
	if diagnostic != "" {
		a.Diagnostics = append(a.Diagnostics, diagnostic)
	}
	a.UpdatedAt = c.opts.Now()
	c.alerts[alertKey] = a
	return a.ID
}

// requestScopeMatchesLocked rejects ambiguous trace reuse before changing any
// retained evidence or capture. In particular, unknown ownership cannot be
// promoted to a tenant, and an expired alert cannot be reassigned to a tenant.
func (c *Center) requestScopeMatchesLocked(req HTTPContext) bool {
	k := banKey(req.SiteID, req.TraceID)
	if prior, ok := c.requests[k]; ok && (prior.SiteID != req.SiteID || prior.TenantID != req.TenantID) {
		return false
	}
	if prior, ok := c.alerts[k]; ok && (prior.SiteID != req.SiteID || prior.TenantID != req.TenantID) {
		return false
	}
	return true
}

func (c *Center) alertLocked(req HTTPContext, f FinalVerdict) string {
	if !c.requestScopeMatchesLocked(req) {
		return ""
	}
	// The caller's request snapshot, never detector output, owns the alert.
	f.SiteID = req.SiteID
	now := c.opts.Now()
	k := banKey(req.SiteID, req.TraceID)
	if req.TraceID == "" {
		c.sequence++
		k = fmt.Sprintf("anonymous:%d", c.sequence)
	}
	a, ok := c.alerts[k]
	if ok && now.Sub(a.UpdatedAt) < c.opts.AlertTTL {
		a.Count++
		a.UpdatedAt = now
		if f.Verdict > a.Verdict {
			a.Verdict = f.Verdict
		}
		if f.RiskLevel > a.RiskLevel {
			a.RiskLevel = f.RiskLevel
		}
		seen := map[string]bool{}
		for _, e := range a.Evidences {
			seen[fmt.Sprintf("%d:%s:%s", e.Source, e.AttackType, e.PayloadSnippet)] = true
		}
		for _, e := range f.Evidences {
			key := fmt.Sprintf("%d:%s:%s", e.Source, e.AttackType, e.PayloadSnippet)
			if !seen[key] && len(a.Evidences) < 128 {
				seen[key] = true
				a.Evidences = append(a.Evidences, cloneEvidence(e))
			}
		}
		a.Diagnostics = append([]string(nil), f.Diagnostics...)
		c.alerts[k] = a
		return a.ID
	}
	if !ok && len(c.alerts) >= c.opts.AlertCapacity {
		var oldest string
		var t time.Time
		for key, v := range c.alerts {
			if oldest == "" || v.UpdatedAt.Before(t) {
				oldest, t = key, v.UpdatedAt
			}
		}
		delete(c.alerts, oldest)
	}
	c.sequence++
	id := fmt.Sprintf("fusion-%d", c.sequence)
	captureTraceID := req.TraceID
	if f.TraceID != req.TraceID {
		// ReportEvent aggregates on a synthetic client key, not the wire trace.
		captureTraceID = ""
	}
	c.alerts[k] = Alert{ID: id, ClientIP: req.ClientIP, TenantID: req.TenantID, captureTraceID: captureTraceID, FinalVerdict: cloneFinal(f), Count: 1, CreatedAt: now, UpdatedAt: now}
	return id
}

func (c *Center) Alerts() []Alert {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]Alert, 0, len(c.alerts))
	for _, a := range c.alerts {
		a.FinalVerdict = cloneFinal(a.FinalVerdict)
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

func requestFingerprint(req HTTPContext) string {
	// Exact request and principal scope: an approved sample must not whitelist
	// a whole path, IP or unrelated body. Struct JSON encoding sorts map keys.
	return fingerprintContext(req)
}

func digest(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
