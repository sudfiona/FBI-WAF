package rules

import "fbiwaf/internal/tx"

type matchState struct {
	variable string
	value    string
	captures []string
}

func saveMatch(t *tx.Transaction) matchState {
	return matchState{t.MatchedVar, t.MatchedVal, t.Captures}
}

func (s matchState) restore(t *tx.Transaction) {
	t.MatchedVar, t.MatchedVal, t.Captures = s.variable, s.value, s.captures
}

// matchAndApply commits actions only after every condition matches. ParseFile
// stores successive chain conditions as a flat slice owned by the starter.
// Failed chains must not leave partial decisions, scores, TX writes or match
// metadata for the next rule. Stable request-variable caches remain reusable.
func (e *Engine) matchAndApply(t *tx.Transaction, r *Rule) bool {
	before := saveMatch(t)
	if !e.evalRule(t, r) {
		before.restore(t)
		return false
	}
	if len(r.Chain) == 0 {
		e.applyActions(t, r)
		return true
	}
	rootMatch := saveMatch(t)
	children := make([]matchState, len(r.Chain))
	for i, child := range r.Chain {
		if !e.evalRule(t, child) {
			before.restore(t)
			return false
		}
		children[i] = saveMatch(t)
	}
	// Keep the established child-before-starter action order, but evaluate all
	// predicates before any actions and use each member's own match context.
	for i, child := range r.Chain {
		children[i].restore(t)
		e.applyRuleActions(t, child, false)
	}
	rootMatch.restore(t)
	e.applyActions(t, r)
	return true
}
