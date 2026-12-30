package fusion

import (
	"context"
)

// RunModule executes one of the registered synchronous detectors through the
// same timeout, panic, concurrency, and circuit-breaker boundary as the fusion
// scheduler. It is intended for protocol adapters that need the raw result.
func (c *Center) RunModule(ctx context.Context, src Source, req HTTPContext, p Policy) (Result, string) {
	if err := p.Validate(); err != nil {
		return Result{TraceID: req.TraceID, Source: src, Status: ModuleError}, "invalid policy: " + err.Error()
	}
	if !p.Enabled(src) {
		return Result{TraceID: req.TraceID, Source: src, Status: ModuleSkipped}, "module disabled"
	}
	c.mu.RLock()
	m := c.detectors[src]
	c.mu.RUnlock()
	if m == nil {
		return Result{TraceID: req.TraceID, Source: src, Status: ModuleUnknown}, "module unavailable"
	}
	if ctx == nil {
		ctx = context.Background()
	}
	r, diagnostic := m.run(ctx, req, p.SemanticMode)
	return r, diagnostic
}
