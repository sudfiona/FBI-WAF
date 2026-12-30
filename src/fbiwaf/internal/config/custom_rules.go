package config

import (
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// 17C.8 Custom Rules constants & hard bounds.
const (
	MaxCustomRulesPerScope       = 500
	MaxCustomRuleNameRunes       = 64
	MaxCustomConditionsPerGroup  = 20
	MaxCustomConditionsTotal     = 100
	MaxCustomRegexLen            = 512
	DefaultCustomPenaltyTTLSec   = 600
	MaxCustomPenaltyTTLSec       = 86400
	DefaultCustomBlockStatusCode = 403
)

// CustomRule defines one 17C.8 custom rule with AND/OR condition groups.
type CustomRule struct {
	ID                   string                 `json:"id"`
	Name                 string                 `json:"name"`
	Enabled              bool                   `json:"enabled"`
	ObserveOnly          bool                   `json:"observe_only,omitempty"`
	Type                 string                 `json:"type"` // blacklist|whitelist|challenge|auth|block|allow|log|redirect|penalty
	SiteIDs              []string               `json:"site_ids,omitempty"`
	Order                int                    `json:"order"`
	ConditionGroups      []CustomConditionGroup `json:"condition_groups"`
	StatusCode           int                    `json:"status_code,omitempty"`
	RedirectURL          string                 `json:"redirect_url,omitempty"`
	RedirectAllowedHosts []string               `json:"redirect_allowed_hosts,omitempty"`
	PenaltyTTLSec        int                    `json:"penalty_ttl_sec,omitempty"`
	Remark               string                 `json:"remark,omitempty"`
	Version              int                    `json:"version,omitempty"`
}

// CustomConditionGroup is a set of conditions evaluated with logical AND.
// Multiple groups on a CustomRule are evaluated with logical OR (17C.8.1).
type CustomConditionGroup struct {
	Conditions []CustomCondition `json:"conditions"`
}

// CustomCondition is a single predicate in a 17C.8 custom rule.
type CustomCondition struct {
	Field      string   `json:"field"` // site|host|path|method|query|post|header|cookie|body|ip|geo|ja4|session|time
	Key        string   `json:"key,omitempty"`
	Op         string   `json:"op"` // eq|neq|prefix|contains|not_contains|regex|exists|not_exists|cidr|in|not_in|gt|lt|between
	Value      string   `json:"value,omitempty"`
	Values     []string `json:"values,omitempty"`
	IgnoreCase bool     `json:"ignore_case,omitempty"`
}

var (
	validCustomRuleIDRe = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
	// Heuristic ReDoS detector rejecting nested quantifiers like (a+)+, (.*)+, (a|aa)+.
	nestedQuantifierRe = regexp.MustCompile(`\([^)]*[+*][^)]*\)[+*?{]`)
)

var validCustomRuleTypes = map[string]bool{
	"blacklist": true,
	"whitelist": true,
	"challenge": true,
	"auth":      true,
	"block":     true,
	"allow":     true,
	"log":       true,
	"redirect":  true,
	"penalty":   true,
}

var validCustomRuleFields = map[string]bool{
	"site":    true,
	"host":    true,
	"path":    true,
	"method":  true,
	"query":   true,
	"post":    true,
	"header":  true,
	"cookie":  true,
	"body":    true,
	"ip":      true,
	"geo":     true,
	"ja4":     true,
	"session": true,
	"time":    true,
}

var validCustomRuleOps = map[string]bool{
	"eq":           true,
	"neq":          true,
	"prefix":       true,
	"contains":     true,
	"not_contains": true,
	"regex":        true,
	"exists":       true,
	"not_exists":   true,
	"cidr":         true,
	"in":           true,
	"not_in":       true,
	"gt":           true,
	"lt":           true,
	"between":      true,
}

// ValidateCustomRules validates a slice of 17C.8 custom rules.
func ValidateCustomRules(rules []CustomRule) error {
	if len(rules) > MaxCustomRulesPerScope {
		return fmt.Errorf("custom_rules count %d exceeds max %d", len(rules), MaxCustomRulesPerScope)
	}
	seenIDs := make(map[string]bool, len(rules))
	seenNames := make(map[string]bool, len(rules))
	for i, r := range rules {
		at := fmt.Sprintf("custom_rules[%d]", i)
		id := strings.TrimSpace(r.ID)
		if id == "" {
			return fmt.Errorf("%s.id is required", at)
		}
		if !validCustomRuleIDRe.MatchString(id) {
			return fmt.Errorf("%s.id %q must match [a-zA-Z0-9_-]{1,64}", at, id)
		}
		if seenIDs[id] {
			return fmt.Errorf("%s.id %q is duplicated", at, id)
		}
		seenIDs[id] = true

		name := strings.TrimSpace(r.Name)
		if name == "" {
			return fmt.Errorf("%s.name is required", at)
		}
		if utf8.RuneCountInString(name) > MaxCustomRuleNameRunes {
			return fmt.Errorf("%s.name exceeds %d characters", at, MaxCustomRuleNameRunes)
		}
		lowerName := strings.ToLower(name)
		if seenNames[lowerName] {
			return fmt.Errorf("%s.name %q is duplicated", at, name)
		}
		seenNames[lowerName] = true

		typ := strings.ToLower(strings.TrimSpace(r.Type))
		if !validCustomRuleTypes[typ] {
			return fmt.Errorf("%s.type %q is invalid", at, r.Type)
		}
		if r.StatusCode != 0 && (r.StatusCode < 400 || r.StatusCode > 599) {
			return fmt.Errorf("%s.status_code must be between 400 and 599", at)
		}
		if typ == "redirect" {
			if err := validateCustomRedirectURL(r.RedirectURL, r.RedirectAllowedHosts); err != nil {
				return fmt.Errorf("%s.redirect_url: %w", at, err)
			}
		}
		if typ == "penalty" {
			ttl := r.PenaltyTTLSec
			if ttl == 0 {
				ttl = DefaultCustomPenaltyTTLSec
			}
			if ttl < 1 || ttl > MaxCustomPenaltyTTLSec {
				return fmt.Errorf("%s.penalty_ttl_sec must be between 1 and %d", at, MaxCustomPenaltyTTLSec)
			}
		}

		if len(r.ConditionGroups) == 0 {
			return fmt.Errorf("%s.condition_groups must have at least 1 group", at)
		}
		totalConds := 0
		for gi, g := range r.ConditionGroups {
			if len(g.Conditions) == 0 {
				return fmt.Errorf("%s.condition_groups[%d].conditions must not be empty", at, gi)
			}
			if len(g.Conditions) > MaxCustomConditionsPerGroup {
				return fmt.Errorf("%s.condition_groups[%d] exceeds max %d conditions", at, gi, MaxCustomConditionsPerGroup)
			}
			totalConds += len(g.Conditions)
			for ci, c := range g.Conditions {
				if err := validateCustomCondition(c); err != nil {
					return fmt.Errorf("%s.condition_groups[%d].conditions[%d]: %w", at, gi, ci, err)
				}
			}
		}
		if totalConds > MaxCustomConditionsTotal {
			return fmt.Errorf("%s total conditions %d exceeds max %d", at, totalConds, MaxCustomConditionsTotal)
		}
	}
	return nil
}

func validateCustomCondition(c CustomCondition) error {
	field := strings.ToLower(strings.TrimSpace(c.Field))
	if !validCustomRuleFields[field] {
		return fmt.Errorf("invalid field %q", c.Field)
	}
	op := strings.ToLower(strings.TrimSpace(c.Op))
	if !validCustomRuleOps[op] {
		return fmt.Errorf("invalid op %q", c.Op)
	}
	switch field {
	case "query", "post", "header", "cookie":
		if strings.TrimSpace(c.Key) == "" {
			return fmt.Errorf("field %q requires key", field)
		}
	}
	switch op {
	case "exists", "not_exists":
		return nil
	case "regex":
		if c.Value == "" {
			return fmt.Errorf("regex op requires non-empty pattern")
		}
		if err := ValidateSafeRegex(c.Value); err != nil {
			return err
		}
	case "cidr":
		vals := conditionValues(c)
		if len(vals) == 0 {
			return fmt.Errorf("cidr op requires at least one IP/CIDR")
		}
		for _, v := range vals {
			if err := validateCustomIPOrCIDR(v); err != nil {
				return err
			}
		}
	case "in", "not_in":
		if len(conditionValues(c)) == 0 {
			return fmt.Errorf("%s op requires values", op)
		}
	case "gt", "lt":
		if _, err := strconv.Atoi(strings.TrimSpace(c.Value)); err != nil {
			return fmt.Errorf("%s op requires integer value", op)
		}
	case "between":
		if field == "time" {
			if err := validateTimeRange(c.Value); err != nil {
				return err
			}
		} else {
			parts := strings.Split(c.Value, "-")
			if len(parts) != 2 {
				return fmt.Errorf("between op requires 'min-max' value")
			}
			if _, err := strconv.Atoi(strings.TrimSpace(parts[0])); err != nil {
				return fmt.Errorf("between min must be integer")
			}
			if _, err := strconv.Atoi(strings.TrimSpace(parts[1])); err != nil {
				return fmt.Errorf("between max must be integer")
			}
		}
	default:
		if len(conditionValues(c)) == 0 {
			return fmt.Errorf("op %q requires value", op)
		}
	}
	return nil
}

// ValidateSafeRegex checks regex syntax and rejects pathological ReDoS patterns (17C.8.2).
func ValidateSafeRegex(pattern string) error {
	if len(pattern) > MaxCustomRegexLen {
		return fmt.Errorf("regex pattern length %d exceeds max %d", len(pattern), MaxCustomRegexLen)
	}
	if nestedQuantifierRe.MatchString(pattern) {
		return fmt.Errorf("regex pattern rejected by ReDoS guard (nested quantifiers)")
	}
	if _, err := regexp.Compile(pattern); err != nil {
		return fmt.Errorf("invalid regex: %w", err)
	}
	return nil
}

func validateCustomRedirectURL(raw string, allowedHosts []string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fmt.Errorf("redirect_url is required")
	}
	// Relative path on same origin: must start with "/" and NOT "//" or "/\" (open redirect).
	if strings.HasPrefix(raw, "/") {
		if strings.HasPrefix(raw, "//") || strings.HasPrefix(raw, `/\`) {
			return fmt.Errorf("protocol-relative redirect URL is forbidden")
		}
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("must be relative path or http(s) URL")
	}
	if len(allowedHosts) == 0 {
		return fmt.Errorf("external redirect URL requires redirect_allowed_hosts allowlist")
	}
	host := strings.ToLower(u.Hostname())
	for _, ah := range allowedHosts {
		if strings.ToLower(strings.TrimSpace(ah)) == host {
			return nil
		}
	}
	return fmt.Errorf("redirect host %q is not in redirect_allowed_hosts", host)
}

func validateCustomIPOrCIDR(raw string) error {
	raw = strings.TrimSpace(raw)
	if _, err := netip.ParsePrefix(raw); err == nil {
		return nil
	}
	if _, err := netip.ParseAddr(raw); err == nil {
		return nil
	}
	if parts := strings.Split(raw, "-"); len(parts) == 2 {
		a, errA := netip.ParseAddr(strings.TrimSpace(parts[0]))
		b, errB := netip.ParseAddr(strings.TrimSpace(parts[1]))
		if errA == nil && errB == nil && a.Is4() == b.Is4() && a.Compare(b) <= 0 {
			return nil
		}
	}
	return fmt.Errorf("invalid IP/CIDR/range %q", raw)
}

func validateTimeRange(raw string) error {
	parts := strings.Split(strings.TrimSpace(raw), "-")
	if len(parts) != 2 {
		return fmt.Errorf("time range must be HH:MM-HH:MM")
	}
	for _, p := range parts {
		hm := strings.Split(strings.TrimSpace(p), ":")
		if len(hm) != 2 {
			return fmt.Errorf("invalid time %q, expected HH:MM", p)
		}
		h, errH := strconv.Atoi(hm[0])
		m, errM := strconv.Atoi(hm[1])
		if errH != nil || errM != nil || h < 0 || h > 23 || m < 0 || m > 59 {
			return fmt.Errorf("invalid time %q, expected HH:MM (00:00-23:59)", p)
		}
	}
	return nil
}

func conditionValues(c CustomCondition) []string {
	if len(c.Values) > 0 {
		out := make([]string, 0, len(c.Values))
		for _, v := range c.Values {
			if s := strings.TrimSpace(v); s != "" {
				out = append(out, s)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	if s := strings.TrimSpace(c.Value); s != "" {
		return []string{s}
	}
	return nil
}
