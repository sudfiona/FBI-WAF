package fusion

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"
)

type ModuleOptions struct {
	Timeout          time.Duration
	MaxConcurrent    int
	FailureThreshold int
	ResetAfter       time.Duration
}

type module struct {
	source    Source
	detect    Detector
	opts      ModuleOptions
	slots     chan struct{}
	mu        sync.Mutex
	failures  int
	openUntil time.Time
	now       func() time.Time
}

func (c *Center) Register(src Source, detect Detector, o ModuleOptions) error {
	if src < ModuleGateway || src > ModuleResponseScan || src == ModuleRASP || src == ModuleHIPS || src == ModuleResponseScan || detect == nil {
		return fmt.Errorf("invalid synchronous detector")
	}
	if o.Timeout <= 0 {
		o.Timeout = 12 * time.Millisecond
		if src == ModuleSemanticEngine {
			o.Timeout = 25 * time.Millisecond
		}
	}
	if o.MaxConcurrent <= 0 {
		o.MaxConcurrent = 8
	}
	if o.FailureThreshold <= 0 {
		o.FailureThreshold = 10
	}
	if o.ResetAfter <= 0 {
		o.ResetAfter = 30 * time.Second
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.detectors[src] = &module{source: src, detect: detect, opts: o, slots: make(chan struct{}, o.MaxConcurrent), now: c.opts.Now}
	return nil
}

func (c *Center) SetOverloaded(v bool) { c.overloaded.Store(v) }

func (m *module) run(ctx context.Context, req HTTPContext, modes ...string) (Result, string) {
	failure := func(status ModuleStatus, diagnostic string) (Result, string) {
		return Result{TraceID: req.TraceID, Source: m.source, Status: status}, diagnostic
	}
	m.mu.Lock()
	open := m.now().Before(m.openUntil)
	m.mu.Unlock()
	if open {
		if m.source == ModuleSemanticEngine {
			return failure(ModuleUnknown, "semantic_circuit_open")
		}
		return failure(ModuleUnknown, fmt.Sprintf("module_%d_circuit_open", m.source))
	}
	select {
	case m.slots <- struct{}{}:
	default:
		return failure(ModuleSkipped, fmt.Sprintf("module_%d_queue_full", m.source))
	}
	timeout := m.opts.Timeout
	if m.source == ModuleSemanticEngine {
		mode := reqPolicyMode(ctx)
		if len(modes) > 0 {
			mode = modes[0]
		}
		switch mode {
		case "low":
			if timeout > 3*time.Millisecond {
				timeout = 3 * time.Millisecond
			}
		case "standard", "":
			if timeout > 8*time.Millisecond {
				timeout = 8 * time.Millisecond
			}
		case "high":
			if timeout > 25*time.Millisecond {
				timeout = 25 * time.Millisecond
			}
		}
	}
	child, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	type answer struct {
		r   Result
		err error
	}
	ch := make(chan answer, 1)
	go func() {
		defer func() { <-m.slots }()
		var a answer
		defer func() {
			if p := recover(); p != nil {
				a.err = fmt.Errorf("module panic: %v", p)
			}
			ch <- a
		}()
		a.r, a.err = m.detect(child, cloneContext(req))
	}()
	var a answer
	select {
	case a = <-ch:
		if child.Err() != nil {
			a.err = child.Err()
		}
	case <-child.Done():
		a.err = child.Err()
	}
	m.mu.Lock()
	if a.err != nil && child.Err() == nil {
		m.failures++
		if m.failures >= m.opts.FailureThreshold {
			m.openUntil = m.now().Add(m.opts.ResetAfter)
		}
	} else {
		// D2 counts consecutive transport/service failures; a deadline is D1
		// and must not carry an older connection-failure streak forward.
		m.failures = 0
		m.openUntil = time.Time{}
	}
	m.mu.Unlock()
	if a.err != nil {
		if m.source == ModuleSemanticEngine && child.Err() != nil {
			return failure(ModuleTimeout, "semantic_timeout")
		}
		if m.source == ModuleRuleEngine {
			return failure(ModuleError, "rule_engine_error")
		}
		return failure(ModuleError, fmt.Sprintf("module_%d_error: %v", m.source, a.err))
	}
	if a.r.Source != ModuleUnspecified && a.r.Source != m.source || a.r.TraceID != "" && a.r.TraceID != req.TraceID {
		return failure(ModuleError, fmt.Sprintf("module_%d_protocol_error", m.source))
	}
	a.r.Source = m.source
	a.r.TraceID = req.TraceID
	return a.r, ""
}

type policyModeKey struct{}

func reqPolicyMode(ctx context.Context) string { s, _ := ctx.Value(policyModeKey{}).(string); return s }

func (c *Center) detectModules(ctx context.Context, req HTTPContext, p Policy) ([]Result, []string) {
	c.mu.RLock()
	mods := make([]*module, 0, len(c.detectors))
	for src, m := range c.detectors {
		if p.Enabled(src) {
			mods = append(mods, m)
		}
	}
	c.mu.RUnlock()
	type answer struct {
		r          Result
		diagnostic string
	}
	ch := make(chan answer, len(mods))
	ctx = context.WithValue(ctx, policyModeKey{}, p.SemanticMode)
	degraded := c.overloaded.Load() && p.SemanticMode == "high"
	if degraded {
		ctx = context.WithValue(ctx, policyModeKey{}, "standard")
	}
	for _, m := range mods {
		go func(m *module) {
			r, d := m.run(ctx, req)
			ch <- answer{r, d}
		}(m)
	}
	var results []Result
	var diagnostics []string
	if degraded {
		diagnostics = append(diagnostics, "resource_degrade")
	}
	for range mods {
		a := <-ch
		if a.diagnostic != "" {
			diagnostics = append(diagnostics, a.diagnostic)
			if p.DecisionProfile == "normalized-v1" {
				results = append(results, a.r)
			}
		} else {
			results = append(results, a.r)
			// Diagnostics never contribute score. Bound untrusted module output
			// and flatten control characters before exposing it to audit/UI.
			for i, d := range a.r.Diagnostics {
				if i >= 8 {
					break
				}
				if len(d) > 256 {
					d = d[:256]
				}
				d = strings.Map(func(r rune) rune {
					if r < 32 || r == 127 {
						return ' '
					}
					return r
				}, d)
				if d != "" {
					diagnostics = append(diagnostics, d)
				}
			}
		}
	}
	return results, diagnostics
}
