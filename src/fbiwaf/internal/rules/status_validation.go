package rules

import (
	"fmt"
	"strconv"
	"strings"
)

// validateStatusActions restricts explicit codes to the error-page range the
// gateway can represent. Inline disruptive arguments retain their historical
// lowercase status: prefix; bare disruptive actions still use runtime defaults.
func (r *Rule) validateStatusActions() error {
	for _, a := range r.Actions {
		value := a.Arg
		switch a.Name {
		case "status":
		case "deny", "block", "drop":
			if value == "" {
				continue
			}
			value = strings.TrimPrefix(value, "status:")
		default:
			continue
		}
		n, err := strconv.Atoi(value)
		if err != nil || n < 400 || n > 599 {
			return fmt.Errorf("invalid status action: expected an integer from 400 to 599, got %s:%q", a.Name, a.Arg)
		}
	}
	return nil
}
