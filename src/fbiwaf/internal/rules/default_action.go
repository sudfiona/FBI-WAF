package rules

import (
	"fmt"
	"strings"
)

// defaultActionGroup identifies mutually exclusive single-value actions. Input
// transforms deliberately have no group: defaults precede explicit transforms,
// so an explicit t:none resets the entire inherited transform chain.
func defaultActionGroup(name string) string {
	switch name {
	case "deny", "block", "drop", "pass", "allow", "redirect":
		return "disruptive"
	case "log", "nolog":
		return "log"
	case "auditlog", "noauditlog":
		return "auditlog"
	default:
		return name
	}
}

// parseDefaultActions intentionally supports only phase, decision, status, log
// markers and transforms. Per-rule metadata, control and side effects are not
// valid defaults. Declarations are selected by the rule's effective phase.
func parseDefaultActions(rest string) ([]Action, error) {
	raw, _, err := scanArgs(rest)
	if err != nil {
		return nil, err
	}
	content := strings.TrimSpace(raw)
	if len(content) >= 2 && ((content[0] == '"' && content[len(content)-1] == '"') ||
		(content[0] == '\'' && content[len(content)-1] == '\'') ||
		(content[0] == '[' && content[len(content)-1] == ']')) {
		content = content[1 : len(content)-1]
	}
	// Unlike ordinary historical action lists, a new default declaration must
	// not silently swallow empty entries or an unterminated inner quote.
	var quote byte
	start := 0
	for i := 0; i < len(content); i++ {
		c := content[i]
		if quote != 0 {
			if c == '\\' && i+1 < len(content) {
				i++
			} else if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
		} else if c == ',' {
			if strings.TrimSpace(content[start:i]) == "" {
				return nil, fmt.Errorf("empty default action")
			}
			start = i + 1
		}
	}
	if quote != 0 {
		return nil, fmt.Errorf("unterminated default action quote")
	}
	if strings.TrimSpace(content[start:]) == "" {
		return nil, fmt.Errorf("empty default action")
	}
	actions := parseActions(raw)
	seen := make(map[string]bool)
	for _, a := range actions {
		switch a.Name {
		case "phase", "status", "t", "deny", "drop":
			if a.Name == "t" && strings.EqualFold(a.Arg, "none") {
				return nil, fmt.Errorf("t:none is not permitted in default actions")
			}
		case "pass", "allow", "log", "nolog", "auditlog", "noauditlog":
			if a.Arg != "" {
				return nil, fmt.Errorf("default action %q does not accept an argument", a.Name)
			}
		default:
			return nil, fmt.Errorf("unsupported default action %q", a.Name)
		}
		group := defaultActionGroup(a.Name)
		if group != "t" && seen[group] {
			return nil, fmt.Errorf("duplicate default action group %q", group)
		}
		seen[group] = true
	}
	if !seen["phase"] || !seen["disruptive"] {
		return nil, fmt.Errorf("phase and one disruptive action (including pass) are required")
	}
	r := &Rule{Actions: actions, Op: OpSpec{Name: "unconditionalmatch"}}
	if err := r.validationError(); err != nil {
		return nil, err
	}
	return actions, nil
}

func mergeDefaultActions(defaults, explicit []Action, chainChild bool) []Action {
	if len(defaults) == 0 {
		return explicit
	}
	// block requests the default disruptive action. Its validated inline status
	// remains a status action even when the selected decision is pass or allow.
	expanded := make([]Action, 0, len(explicit))
	for _, a := range explicit {
		if a.Name == "block" {
			for _, d := range defaults {
				if defaultActionGroup(d.Name) == "disruptive" {
					if findAction(explicit, "status") != nil || a.Arg != "" {
						// A copied inline default must not overwrite an explicit
						// status that happened to precede block in source order.
						d.Arg = ""
					}
					expanded = append(expanded, d)
					if a.Arg != "" {
						expanded = append(expanded, Action{Name: "status", Arg: strings.TrimPrefix(a.Arg, "status:")})
					}
					break
				}
			}
		} else {
			expanded = append(expanded, a)
		}
	}
	explicit = expanded
	overridden := make(map[string]bool, len(explicit))
	for _, a := range explicit {
		overridden[defaultActionGroup(a.Name)] = true
		// An inline decision status is also an explicit status declaration.
		if (a.Name == "deny" || a.Name == "block" || a.Name == "drop") && a.Arg != "" {
			overridden["status"] = true
		}
	}
	merged := make([]Action, 0, len(defaults)+len(explicit))
	for _, a := range defaults {
		// Chain scheduling and the default decision belong to the starter.
		// Each child still transforms its own input using file-local defaults.
		if chainChild && a.Name != "t" {
			continue
		}
		if a.Name == "t" || !overridden[defaultActionGroup(a.Name)] {
			merged = append(merged, a)
		}
	}
	return append(merged, explicit...)
}
