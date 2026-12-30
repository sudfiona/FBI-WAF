package rules

import (
	"strconv"
	"strings"

	"fbiwaf/internal/tx"
)

// valuesFor resolves a variable's candidate values for one rule, applying the
// rule's transform chain once and memoising the result on the transaction.
// Without the memo every rule re-decodes and re-lowercases multi-kilobyte
// bodies, which dominates CPU on large POST requests.
func (e *Engine) valuesFor(t *tx.Transaction, vs VarSpec, r *Rule) []string {
	name := strings.ToUpper(vs.Name)
	if cacheable(name) {
		// Count and body visibility change the resolved view, even when the
		// underlying buffered request and transform chain are unchanged.
		view := byte('0')
		if t.BodyAccessOff {
			view++
		}
		if vs.Count {
			view += 2
		}
		key := string([]byte{view}) + name + "\x00" + vs.Param + "\x00" + r.TKey
		if v, ok := t.CacheGet(key); ok {
			return v
		}
		v := e.resolveValues(t, vs, r)
		t.CacheSet(key, v)
		return v
	}
	return e.resolveValues(t, vs, r)
}

func (e *Engine) resolveValues(t *tx.Transaction, vs VarSpec, r *Rule) []string {
	values := e.getVar(t, vs)
	if vs.Count {
		return []string{strconv.Itoa(len(values))}
	}
	if len(r.T) == 0 {
		return values
	}
	out := make([]string, len(values))
	for i, v := range values {
		out[i] = ApplyTransforms(r.T, v)
	}
	return out
}

// cacheable reports whether a variable is stable for a request-body view.
// Response variables can be queried before the response exists, then change
// with its arrival or an access toggle. Resolve them live across all phases.
// Accumulator-style variables also change mid-request and are never memoised.
func cacheable(name string) bool {
	if strings.HasPrefix(name, "RESPONSE_") {
		return false
	}
	switch name {
	case "TX", "SESSION", "MATCHED_VAR", "MATCHED_VAR_NAME", "MATCHED_VARS":
		return false
	}
	return name != ""
}
