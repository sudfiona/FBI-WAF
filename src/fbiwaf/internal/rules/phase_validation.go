package rules

import (
	"fmt"
	"strconv"
)

// validatePhaseActions rejects declarations that cannot be scheduled by the
// gateway. Validate every occurrence, even one overridden by an earlier phase
// or a chain starter; otherwise a typo can silently become an inactive rule.
func (r *Rule) validatePhaseActions() error {
	for _, a := range r.Actions {
		if a.Name != "phase" {
			continue
		}
		n, err := strconv.Atoi(a.Arg)
		if err != nil || n < 1 || n > 4 {
			return fmt.Errorf("invalid phase action: expected an integer from 1 to 4, got %q", a.Arg)
		}
	}
	return nil
}
