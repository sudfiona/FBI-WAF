package rules

import "fbiwaf/internal/tx"

// Snapshot pins one request's compiled rules, options and disabled IDs. It has
// no publication methods. Parsed rules are immutable after publication; only
// the mutable disabled map needs copying. Release the snapshot with the request
// so obsolete rule sets can be collected after in-flight requests finish.
type Snapshot struct {
	engine Engine
}

// Snapshot captures all detector state under one lock. Independent control-plane
// calls (Replace, SetOptions, SetDisabled) are still independent publications;
// this does not make a multi-call configuration update atomic.
func (e *Engine) Snapshot() *Snapshot {
	e.mu.RLock()
	defer e.mu.RUnlock()
	disabled := make(map[string]bool, len(e.disabled))
	for id, off := range e.disabled {
		disabled[id] = off
	}
	return &Snapshot{engine: Engine{rules: e.rules, opts: e.opts, disabled: disabled}}
}

func (s *Snapshot) Evaluate(t *tx.Transaction, phase int) {
	s.engine.Evaluate(t, phase)
}

func (s *Snapshot) Detect(t *tx.Transaction, phase int, include func(file, tags string) bool) {
	s.engine.Detect(t, phase, include)
}

func (s *Snapshot) EvaluateSemantic(t *tx.Transaction) {
	s.engine.EvaluateSemantic(t)
}

func (s *Snapshot) EvaluateResponseSemantic(t *tx.Transaction) {
	s.engine.EvaluateResponseSemantic(t)
}
