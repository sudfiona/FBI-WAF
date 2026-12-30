package rules

import "fmt"

// validateActionNames accepts only actions consumed by this engine. Metadata
// and the existing log markers remain valid; accepting an action name does not
// imply support for every upstream parameter or runtime-control option.
func (r *Rule) validateActionNames() error {
	for _, a := range r.Actions {
		switch a.Name {
		case "id", "msg", "tag", "severity", "setvar", "deny", "block", "drop",
			"pass", "allow", "redirect", "status", "capture", "ctl", "logdata",
			"tag-type", "noscore", "logonly", "t", "phase", "chain", "log", "nolog",
			"auditlog", "noauditlog", "ver", "paranoia":
			continue
		}
		return fmt.Errorf("unsupported action %q", a.Name)
	}
	return nil
}
