package rules

import (
	"fmt"
	"strings"
)

// validateCtlActions restricts source controls to the existing boolean knobs.
// This is a loading contract, not a promise of full upstream ctl semantics.
func (r *Rule) validateCtlActions() error {
	for _, a := range r.Actions {
		if a.Name != "ctl" {
			continue
		}
		for _, pair := range strings.Split(a.Arg, ",") {
			key, value, ok := strings.Cut(pair, "=")
			if !ok {
				return fmt.Errorf("invalid ctl action: expected key=value, got %q", pair)
			}
			key = strings.ToLower(strings.TrimSpace(key))
			switch key {
			case "ruleengine", "requestbodyaccess", "responsebodyaccess":
			default:
				return fmt.Errorf("invalid ctl action: unsupported control %q", key)
			}
			switch strings.ToLower(strings.TrimSpace(value)) {
			case "on", "off", "0", "1":
			default:
				return fmt.Errorf("invalid ctl action: unsupported value %q for %s", value, key)
			}
		}
	}
	return nil
}
