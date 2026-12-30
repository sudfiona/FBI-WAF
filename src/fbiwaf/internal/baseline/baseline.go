package baseline

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// Config controls statistical baseline learning and RASP reverse-ban correlation.
type Config struct {
	Enabled             bool    `json:"enabled"`
	MinLearningSamples  int     `json:"min_learning_samples"`
	LengthDriftRatio    float64 `json:"length_drift_ratio"`
	RASPReverseBan      bool    `json:"rasp_reverse_ban"`
	RASPAutoBanSec      int     `json:"rasp_auto_ban_sec"`
	DefaultWhitelistTTL int     `json:"default_whitelist_ttl_sec"`
}

// Observation feeds one benign gateway request into the statistical baseline.
type Observation struct {
	SiteID    string
	Method    string
	Route     string
	QueryLen  int
	BodyLen   int
	Timestamp time.Time
}

// RouteProfile summarizes learned normal behavior for one site route.
type RouteProfile struct {
	Key          string    `json:"key"`
	SiteID       string    `json:"site_id"`
	Method       string    `json:"method"`
	Route        string    `json:"route"`
	Samples      int64     `json:"samples"`
	AvgQueryLen  float64   `json:"avg_query_len"`
	MaxQueryLen  int       `json:"max_query_len"`
	AvgBodyLen   float64   `json:"avg_body_len"`
	MaxBodyLen   int       `json:"max_body_len"`
	State        string    `json:"state"` // learning | active
	DriftAlerts  int64     `json:"drift_alerts"`
	LastObserved time.Time `json:"last_observed"`
}

// DriftAlert is emitted when an active baseline detects a statistical anomaly.
type DriftAlert struct {
	Detected bool    `json:"detected"`
	Reason   string  `json:"reason,omitempty"`
	Ratio    float64 `json:"ratio,omitempty"`
}

// Recommendation is a narrow, human-approvable self-learning whitelist candidate.
type Recommendation struct {
	ID         string     `json:"id"`
	SiteID     string     `json:"site_id"`
	Route      string     `json:"route"`
	Param      string     `json:"param,omitempty"`
	RuleID     string     `json:"rule_id"`
	Reason     string     `json:"reason"`
	HitCount   int        `json:"hit_count"`
	Status     string     `json:"status"` // pending | approved | rejected | expired
	TTLSec     int        `json:"ttl_sec"`
	CreatedAt  time.Time  `json:"created_at"`
	DecidedAt  *time.Time `json:"decided_at,omitempty"`
	DecidedBy  string     `json:"decided_by,omitempty"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
}

// TraceEntry binds a gateway TraceID to its verified client IP for RASP correlation.
type TraceEntry struct {
	TraceID   string
	SiteID    string
	ClientIP  string
	ExpiresAt time.Time
}

// RASPCorrelation reports the result of correlating a RASP block event with gateway traffic.
type RASPCorrelation struct {
	Matched    bool   `json:"matched"`
	TraceID    string `json:"trace_id"`
	SiteID     string `json:"site_id,omitempty"`
	ClientIP   string `json:"client_ip,omitempty"`
	AutoBanSec int    `json:"auto_ban_sec,omitempty"`
	Sink       string `json:"sink,omitempty"`
}

// Engine internalizes uuWAF statistical behavior baselines, self-learning whitelist
// recommendations, and RASP-to-gateway TraceID auto-ban correlation.
type Engine struct {
	mu       sync.RWMutex
	cfg      Config
	profiles map[string]*RouteProfile
	recs     []*Recommendation
	recByID  map[string]*Recommendation
	recByKey map[string]*Recommendation
	traces   map[string]TraceEntry
	nowFn    func() time.Time
}

const (
	maxProfiles = 4096
	maxRecs     = 1024
	maxTraces   = 16384
)

// NewEngine creates a bounded baseline and correlation engine.
func NewEngine(cfg Config) *Engine {
	cfg = normalizeConfig(cfg)
	return &Engine{
		cfg:      cfg,
		profiles: make(map[string]*RouteProfile),
		recByID:  make(map[string]*Recommendation),
		recByKey: make(map[string]*Recommendation),
		traces:   make(map[string]TraceEntry),
		nowFn:    time.Now,
	}
}

func normalizeConfig(c Config) Config {
	if c.MinLearningSamples <= 0 {
		c.MinLearningSamples = 50
	}
	if c.LengthDriftRatio <= 1.0 {
		c.LengthDriftRatio = 4.0
	}
	if c.RASPAutoBanSec <= 0 {
		c.RASPAutoBanSec = 1800
	}
	if c.DefaultWhitelistTTL <= 0 {
		c.DefaultWhitelistTTL = 7 * 86400
	}
	return c
}

// Config returns a copy of the active baseline configuration.
func (e *Engine) Config() Config {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.cfg
}

// SetConfig updates baseline learning and RASP reverse-ban settings.
func (e *Engine) SetConfig(c Config) Config {
	c = normalizeConfig(c)
	e.mu.Lock()
	e.cfg = c
	e.mu.Unlock()
	return c
}

// Observe updates statistical route profiles and reports length-drift anomalies once active.
func (e *Engine) Observe(obs Observation) DriftAlert {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.cfg.Enabled {
		return DriftAlert{}
	}
	ts := obs.Timestamp
	if ts.IsZero() {
		ts = e.nowFn().UTC()
	}
	route := normalizeRoute(obs.Route)
	key := obs.SiteID + "|" + strings.ToUpper(obs.Method) + "|" + route
	p, ok := e.profiles[key]
	if !ok {
		if len(e.profiles) >= maxProfiles {
			return DriftAlert{}
		}
		p = &RouteProfile{
			Key:    key,
			SiteID: obs.SiteID,
			Method: strings.ToUpper(obs.Method),
			Route:  route,
			State:  "learning",
		}
		e.profiles[key] = p
	}

	var alert DriftAlert
	if p.State == "active" {
		qThresh := maxFloat(float64(p.MaxQueryLen), 64) * e.cfg.LengthDriftRatio
		bThresh := maxFloat(float64(p.MaxBodyLen), 256) * e.cfg.LengthDriftRatio
		if float64(obs.QueryLen) > qThresh {
			p.DriftAlerts++
			alert = DriftAlert{Detected: true, Reason: fmt.Sprintf("查询长度偏离学习基线 (%d > %.0f)", obs.QueryLen, qThresh), Ratio: float64(obs.QueryLen) / maxFloat(float64(p.MaxQueryLen), 1)}
		} else if float64(obs.BodyLen) > bThresh {
			p.DriftAlerts++
			alert = DriftAlert{Detected: true, Reason: fmt.Sprintf("请求体长度偏离学习基线 (%d > %.0f)", obs.BodyLen, bThresh), Ratio: float64(obs.BodyLen) / maxFloat(float64(p.MaxBodyLen), 1)}
		}
	}

	if !alert.Detected {
		p.Samples++
		n := float64(p.Samples)
		p.AvgQueryLen += (float64(obs.QueryLen) - p.AvgQueryLen) / n
		p.AvgBodyLen += (float64(obs.BodyLen) - p.AvgBodyLen) / n
		if obs.QueryLen > p.MaxQueryLen {
			p.MaxQueryLen = obs.QueryLen
		}
		if obs.BodyLen > p.MaxBodyLen {
			p.MaxBodyLen = obs.BodyLen
		}
		if p.Samples >= int64(e.cfg.MinLearningSamples) {
			p.State = "active"
		}
	}
	p.LastObserved = ts
	return alert
}

// Profiles returns learned route profiles ordered by sample volume.
func (e *Engine) Profiles() []RouteProfile {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]RouteProfile, 0, len(e.profiles))
	for _, p := range e.profiles {
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Samples > out[j].Samples })
	if len(out) > 200 {
		out = out[:200]
	}
	return out
}

// SuggestWhitelist records or increments a narrow self-learning whitelist recommendation.
func (e *Engine) SuggestWhitelist(siteID, route, param, ruleID, reason string, ttlSec int) *Recommendation {
	e.mu.Lock()
	defer e.mu.Unlock()
	if ttlSec <= 0 {
		ttlSec = e.cfg.DefaultWhitelistTTL
	}
	nr := normalizeRoute(route)
	rk := siteID + "|" + nr + "|" + param + "|" + ruleID
	if existing, ok := e.recByKey[rk]; ok && existing.Status == "pending" {
		existing.HitCount++
		if reason != "" {
			existing.Reason = reason
		}
		cp := *existing
		return &cp
	}
	rec := &Recommendation{
		ID:        "wlr_" + randHex(5),
		SiteID:    siteID,
		Route:     nr,
		Param:     param,
		RuleID:    ruleID,
		Reason:    reason,
		HitCount:  1,
		Status:    "pending",
		TTLSec:    ttlSec,
		CreatedAt: e.nowFn().UTC(),
	}
	e.recs = append(e.recs, rec)
	e.recByID[rec.ID] = rec
	e.recByKey[rk] = rec
	if len(e.recs) > maxRecs {
		old := e.recs[0]
		e.recs = e.recs[1:]
		delete(e.recByID, old.ID)
	}
	cp := *rec
	return &cp
}

// DecideRecommendation approves or rejects a pending whitelist recommendation.
func (e *Engine) DecideRecommendation(id, operator string, approve bool) (*Recommendation, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	rec, ok := e.recByID[id]
	if !ok {
		return nil, errors.New("白名单推荐项不存在")
	}
	if rec.Status != "pending" {
		return nil, errors.New("该推荐项已处理")
	}
	now := e.nowFn().UTC()
	rec.DecidedAt = &now
	rec.DecidedBy = operator
	if approve {
		rec.Status = "approved"
		exp := now.Add(time.Duration(rec.TTLSec) * time.Second)
		rec.ExpiresAt = &exp
	} else {
		rec.Status = "rejected"
	}
	cp := *rec
	return &cp, nil
}

// IsWhitelisted checks if an approved, non-expired recommendation covers this exact tuple.
func (e *Engine) IsWhitelisted(siteID, route, param, ruleID string) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	rk := siteID + "|" + normalizeRoute(route) + "|" + param + "|" + ruleID
	rec, ok := e.recByKey[rk]
	if !ok || rec.Status != "approved" || rec.ExpiresAt == nil {
		return false
	}
	return e.nowFn().UTC().Before(*rec.ExpiresAt)
}

// Recommendations returns all recommendations newest first, updating expired statuses.
func (e *Engine) Recommendations() []Recommendation {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.nowFn().UTC()
	out := make([]Recommendation, 0, len(e.recs))
	for i := len(e.recs) - 1; i >= 0; i-- {
		r := e.recs[i]
		if r.Status == "approved" && r.ExpiresAt != nil && !now.Before(*r.ExpiresAt) {
			r.Status = "expired"
		}
		out = append(out, *r)
	}
	return out
}

// RecordTrace binds a gateway TraceID to its verified client IP (bounded TTL 5 min).
func (e *Engine) RecordTrace(traceID, siteID, clientIP string) {
	if traceID == "" || clientIP == "" {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.nowFn().UTC()
	if len(e.traces) >= maxTraces {
		for k, v := range e.traces {
			if now.After(v.ExpiresAt) {
				delete(e.traces, k)
			}
		}
		if len(e.traces) >= maxTraces {
			for k := range e.traces {
				delete(e.traces, k)
				break
			}
		}
	}
	e.traces[traceID] = TraceEntry{
		TraceID:   traceID,
		SiteID:    siteID,
		ClientIP:  clientIP,
		ExpiresAt: now.Add(5 * time.Minute),
	}
}

// CorrelateRASP looks up the verified gateway ClientIP for a RASP block TraceID
// and reports whether reverse auto-ban should be triggered.
func (e *Engine) CorrelateRASP(traceID, sink string, blocked bool) RASPCorrelation {
	e.mu.RLock()
	defer e.mu.RUnlock()
	ent, ok := e.traces[traceID]
	if !ok || e.nowFn().UTC().After(ent.ExpiresAt) {
		return RASPCorrelation{Matched: false, TraceID: traceID, Sink: sink}
	}
	banSec := 0
	if blocked && e.cfg.RASPReverseBan {
		banSec = e.cfg.RASPAutoBanSec
	}
	return RASPCorrelation{
		Matched:    true,
		TraceID:    traceID,
		SiteID:     ent.SiteID,
		ClientIP:   ent.ClientIP,
		AutoBanSec: banSec,
		Sink:       sink,
	}
}

func normalizeRoute(raw string) string {
	p := strings.TrimSpace(raw)
	if idx := strings.IndexByte(p, '?'); idx >= 0 {
		p = p[:idx]
	}
	if p == "" {
		return "/"
	}
	return p
}

func maxFloat(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
