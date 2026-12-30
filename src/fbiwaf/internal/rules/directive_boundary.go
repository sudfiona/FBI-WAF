package rules

import (
	"fmt"
	"strconv"
	"strings"
)

// validateRuleDirectives enforces this parser's explicit directive subset.
// Unsupported configuration invalidates the whole file, not its siblings.
// Logical lines and source positions come from the same continuation pass as
// parsing; tokens use the same ASCII space/tab separators as scanToken.
func validateRuleDirectives(name string, lines []string, starts []int) []error {
	var errs []error
	defaultPhases := make(map[int]bool)
	for i, line := range lines {
		token := line
		if end := strings.IndexAny(token, " \t"); end >= 0 {
			token = token[:end]
		}
		lower := ruleCase(token, false)
		if lower == "secdefaultaction" {
			if actions, err := parseDefaultActions(line[len(token):]); err != nil {
				errs = append(errs, fmt.Errorf("%s:%d: invalid SecDefaultAction: %v", name, starts[i], err))
			} else {
				phase, _ := strconv.Atoi(findAction(actions, "phase").Arg)
				if defaultPhases[phase] {
					errs = append(errs, fmt.Errorf("%s:%d: invalid SecDefaultAction: duplicate defaults for phase %d", name, starts[i], phase))
				}
				defaultPhases[phase] = true
			}
			continue
		}
		if lower == "secrule" || lower == "secaction" {
			continue
		}
		// Bound diagnostics even when an uploaded file has a giant invalid token.
		if len(token) > 80 {
			token = token[:80] + "..."
		}
		errs = append(errs, fmt.Errorf("%s:%d: unsupported directive %q; only SecRule, SecAction and SecDefaultAction are supported", name, starts[i], token))
	}
	return errs
}
