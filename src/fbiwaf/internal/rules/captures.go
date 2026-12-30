package rules

import (
	"strconv"

	"fbiwaf/internal/tx"
)

// storeCaptures publishes bounded standard slots and preserves the old
// namespaced aliases (tx.0 = first subgroup) for existing FBI-WAF rules.
// Only an executed capture action changes these TX slots.
func (e *Engine) storeCaptures(t *tx.Transaction, r *Rule) {
	for i := 0; i < 10; i++ {
		key := strconv.Itoa(i)
		t.SetTX(key, "")
		t.SetTX("tx."+key, "")
	}
	caps := t.Captures
	if len(caps) > 10 {
		caps = caps[:10]
	}
	for i, value := range caps {
		t.SetTX(strconv.Itoa(i), value)
	}
	legacy := caps
	if (r.Op.Name == "rx" || r.Op.Name == "rxglobal") && len(legacy) > 0 {
		legacy = legacy[1:]
	}
	for i, value := range legacy {
		t.SetTX("tx."+strconv.Itoa(i), value)
	}
}
