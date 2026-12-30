package customrules

import (
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"fbiwaf/internal/config"
)

// RequestInput is the normalized request view evaluated by the 17C.8 custom rule engine.
// Used both on the live gateway hot path and in the side-effect-free Sandbox Tester.
type RequestInput struct {
	SiteID       string
	Host         string
	Path         string
	Method       string
	Query        url.Values
	Post         url.Values
	Headers      http.Header
	Cookies      map[string]string
	Body         string
	ClientIP     netip.Addr
	GeoCountry   string
	GeoContinent string
	JA4          string
	SessionID    string
	Now          time.Time
}

// LogHit records a matched log/observe rule that did not terminate evaluation.
type LogHit struct {
	RuleID     string `json:"rule_id"`
	RuleName   string `json:"rule_name"`
	Type       string `json:"type"`
	GroupIndex int    `json:"group_index"`
}

// MatchResult is returned by Engine.Evaluate for a single request.
type MatchResult struct {
	Matched           bool     `json:"matched"`
	RuleID            string   `json:"rule_id,omitempty"`
	RuleName          string   `json:"rule_name,omitempty"`
	Type              string   `json:"type,omitempty"`
	ObserveOnly       bool     `json:"observe_only,omitempty"`
	StatusCode        int      `json:"status_code,omitempty"`
	RedirectURL       string   `json:"redirect_url,omitempty"`
	PenaltyTTLSec     int      `json:"penalty_ttl_sec,omitempty"`
	MatchedGroupIndex int      `json:"matched_group_index"`
	MatchedConditions []string `json:"matched_conditions,omitempty"`
	LogHits           []LogHit `json:"log_hits,omitempty"`
}

// SandboxRuleTrace describes how one rule evaluated against a test request.
type SandboxRuleTrace struct {
	RuleID            string   `json:"rule_id"`
	RuleName          string   `json:"rule_name"`
	Type              string   `json:"type"`
	Enabled           bool     `json:"enabled"`
	ObserveOnly       bool     `json:"observe_only"`
	Matched           bool     `json:"matched"`
	MatchedGroupIndex int      `json:"matched_group_index"`
	MatchedConditions []string `json:"matched_conditions,omitempty"`
}

// SandboxResult is returned by Engine.SandboxTest without mutating live counters or penalties.
type SandboxResult struct {
	FinalDecision MatchResult        `json:"final_decision"`
	Traces        []SandboxRuleTrace `json:"traces"`
	Conflicts     []ConflictReport   `json:"conflicts,omitempty"`
}

// ConflictReport flags two enabled rules with overlapping conditions and conflicting actions (17C.8.3 / 20.4).
type ConflictReport struct {
	RuleAID    string   `json:"rule_a_id"`
	RuleAName  string   `json:"rule_a_name"`
	RuleAType  string   `json:"rule_a_type"`
	RuleBID    string   `json:"rule_b_id"`
	RuleBName  string   `json:"rule_b_name"`
	RuleBType  string   `json:"rule_b_type"`
	SharedKeys []string `json:"shared_fields"`
	Summary    string   `json:"summary"`
}

// EngineStats summarizes live custom rule evaluation metrics.
type EngineStats struct {
	TotalRules   int              `json:"total_rules"`
	EnabledRules int              `json:"enabled_rules"`
	Evaluations  int64            `json:"evaluations"`
	HitsByRule   map[string]int64 `json:"hits_by_rule"`
	HitsByAction map[string]int64 `json:"hits_by_action"`
}

type ipRange struct {
	from netip.Addr
	to   netip.Addr
}

type compiledCondition struct {
	raw        config.CustomCondition
	field      string
	key        string
	op         string
	values     []string
	re         *regexp.Regexp
	prefixes   []netip.Prefix
	addrs      []netip.Addr
	ranges     []ipRange
	numVal     int
	rangeMin   int
	rangeMax   int
	timeStartM int
	timeEndM   int
}

type compiledGroup struct {
	conditions []compiledCondition
}

type compiledRule struct {
	raw     config.CustomRule
	typ     string
	siteSet map[string]bool
	groups  []compiledGroup
	hits    atomic.Int64
}

// Engine is a compiled, thread-safe 17C.8 custom rule evaluator.
type Engine struct {
	rules       []*compiledRule
	evaluations atomic.Int64
	actionHits  map[string]*atomic.Int64
}

var allRuleTypes = []string{"whitelist", "allow", "blacklist", "block", "penalty", "challenge", "auth", "redirect", "log"}

// TypePriority returns the deterministic tie-breaker priority for a rule type (lower executes first, 17C.8.1).
func TypePriority(typ string) int {
	switch strings.ToLower(strings.TrimSpace(typ)) {
	case "whitelist":
		return 1
	case "allow":
		return 2
	case "blacklist":
		return 3
	case "block":
		return 4
	case "penalty":
		return 5
	case "challenge":
		return 6
	case "auth":
		return 7
	case "redirect":
		return 8
	case "log":
		return 9
	default:
		return 99
	}
}

// New compiles validated CustomRules into an executable Engine.
func New(rules []config.CustomRule) (*Engine, error) {
	if err := config.ValidateCustomRules(rules); err != nil {
		return nil, err
	}
	sorted := make([]config.CustomRule, len(rules))
	copy(sorted, rules)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].Order != sorted[j].Order {
			return sorted[i].Order < sorted[j].Order
		}
		return TypePriority(sorted[i].Type) < TypePriority(sorted[j].Type)
	})

	compiled := make([]*compiledRule, 0, len(sorted))
	for _, r := range sorted {
		cr, err := compileRule(r)
		if err != nil {
			return nil, err
		}
		compiled = append(compiled, cr)
	}
	ah := make(map[string]*atomic.Int64, len(allRuleTypes))
	for _, t := range allRuleTypes {
		ah[t] = &atomic.Int64{}
	}
	return &Engine{
		rules:      compiled,
		actionHits: ah,
	}, nil
}

func compileRule(r config.CustomRule) (*compiledRule, error) {
	cr := &compiledRule{
		raw: r,
		typ: strings.ToLower(strings.TrimSpace(r.Type)),
	}
	if len(r.SiteIDs) > 0 {
		cr.siteSet = make(map[string]bool, len(r.SiteIDs))
		for _, sid := range r.SiteIDs {
			if s := strings.TrimSpace(sid); s != "" {
				cr.siteSet[s] = true
			}
		}
	}
	cr.groups = make([]compiledGroup, 0, len(r.ConditionGroups))
	for _, g := range r.ConditionGroups {
		cg := compiledGroup{conditions: make([]compiledCondition, 0, len(g.Conditions))}
		for _, c := range g.Conditions {
			cc, err := compileCondition(c)
			if err != nil {
				return nil, err
			}
			cg.conditions = append(cg.conditions, cc)
		}
		cr.groups = append(cr.groups, cg)
	}
	return cr, nil
}

func compileCondition(c config.CustomCondition) (compiledCondition, error) {
	cc := compiledCondition{
		raw:   c,
		field: strings.ToLower(strings.TrimSpace(c.Field)),
		key:   strings.TrimSpace(c.Key),
		op:    strings.ToLower(strings.TrimSpace(c.Op)),
	}
	if len(c.Values) > 0 {
		for _, v := range c.Values {
			if s := strings.TrimSpace(v); s != "" {
				cc.values = append(cc.values, s)
			}
		}
	}
	if len(cc.values) == 0 && strings.TrimSpace(c.Value) != "" {
		cc.values = []string{strings.TrimSpace(c.Value)}
	}
	switch cc.op {
	case "regex":
		pat := c.Value
		if c.IgnoreCase && !strings.HasPrefix(pat, "(?i)") {
			pat = "(?i)" + pat
		}
		re, err := regexp.Compile(pat)
		if err != nil {
			return cc, err
		}
		cc.re = re
	case "cidr":
		for _, v := range cc.values {
			if p, err := netip.ParsePrefix(v); err == nil {
				cc.prefixes = append(cc.prefixes, p)
			} else if a, err := netip.ParseAddr(v); err == nil {
				cc.addrs = append(cc.addrs, a.Unmap())
			} else if parts := strings.Split(v, "-"); len(parts) == 2 {
				a, errA := netip.ParseAddr(strings.TrimSpace(parts[0]))
				b, errB := netip.ParseAddr(strings.TrimSpace(parts[1]))
				if errA == nil && errB == nil {
					cc.ranges = append(cc.ranges, ipRange{from: a.Unmap(), to: b.Unmap()})
				}
			}
		}
	case "gt", "lt":
		cc.numVal, _ = strconv.Atoi(strings.TrimSpace(c.Value))
	case "between":
		if cc.field == "time" {
			parts := strings.Split(strings.TrimSpace(c.Value), "-")
			if len(parts) == 2 {
				cc.timeStartM = parseHHMM(parts[0])
				cc.timeEndM = parseHHMM(parts[1])
			}
		} else {
			parts := strings.Split(strings.TrimSpace(c.Value), "-")
			if len(parts) == 2 {
				cc.rangeMin, _ = strconv.Atoi(strings.TrimSpace(parts[0]))
				cc.rangeMax, _ = strconv.Atoi(strings.TrimSpace(parts[1]))
			}
		}
	}
	return cc, nil
}

func parseHHMM(s string) int {
	parts := strings.Split(strings.TrimSpace(s), ":")
	if len(parts) != 2 {
		return 0
	}
	h, _ := strconv.Atoi(parts[0])
	m, _ := strconv.Atoi(parts[1])
	return h*60 + m
}

// Len returns the number of compiled rules.
func (e *Engine) Len() int {
	if e == nil {
		return 0
	}
	return len(e.rules)
}

// Evaluate checks the request against enabled rules in priority order and updates live hit counters.
func (e *Engine) Evaluate(in RequestInput) MatchResult {
	if e == nil || len(e.rules) == 0 {
		return MatchResult{}
	}
	if in.Now.IsZero() {
		in.Now = time.Now()
	}
	e.evaluations.Add(1)

	var res MatchResult
	for _, r := range e.rules {
		if !r.raw.Enabled {
			continue
		}
		if len(r.siteSet) > 0 && !r.siteSet[in.SiteID] {
			continue
		}
		gi, conds, ok := matchRule(r, in)
		if !ok {
			continue
		}
		r.hits.Add(1)
		if ctr, exists := e.actionHits[r.typ]; exists {
			ctr.Add(1)
		}
		if r.typ == "log" || r.raw.ObserveOnly {
			res.LogHits = append(res.LogHits, LogHit{
				RuleID:     r.raw.ID,
				RuleName:   r.raw.Name,
				Type:       r.typ,
				GroupIndex: gi,
			})
			continue
		}
		res.Matched = true
		res.RuleID = r.raw.ID
		res.RuleName = r.raw.Name
		res.Type = r.typ
		res.ObserveOnly = r.raw.ObserveOnly
		res.StatusCode = r.raw.StatusCode
		if res.StatusCode == 0 {
			res.StatusCode = config.DefaultCustomBlockStatusCode
		}
		res.RedirectURL = r.raw.RedirectURL
		res.PenaltyTTLSec = r.raw.PenaltyTTLSec
		if res.PenaltyTTLSec == 0 {
			res.PenaltyTTLSec = config.DefaultCustomPenaltyTTLSec
		}
		res.MatchedGroupIndex = gi
		res.MatchedConditions = conds
		return res
	}
	return res
}

// SandboxTest evaluates ALL rules against a test request without mutating hit counters or live state (17C.8.4).
func (e *Engine) SandboxTest(in RequestInput) SandboxResult {
	var out SandboxResult
	if e == nil || len(e.rules) == 0 {
		return out
	}
	if in.Now.IsZero() {
		in.Now = time.Now()
	}
	rawRules := make([]config.CustomRule, 0, len(e.rules))
	for _, r := range e.rules {
		rawRules = append(rawRules, r.raw)
		tr := SandboxRuleTrace{
			RuleID:      r.raw.ID,
			RuleName:    r.raw.Name,
			Type:        r.typ,
			Enabled:     r.raw.Enabled,
			ObserveOnly: r.raw.ObserveOnly,
		}
		if r.raw.Enabled && (len(r.siteSet) == 0 || r.siteSet[in.SiteID]) {
			if gi, conds, ok := matchRule(r, in); ok {
				tr.Matched = true
				tr.MatchedGroupIndex = gi
				tr.MatchedConditions = conds
				if r.typ == "log" || r.raw.ObserveOnly {
					out.FinalDecision.LogHits = append(out.FinalDecision.LogHits, LogHit{
						RuleID:     r.raw.ID,
						RuleName:   r.raw.Name,
						Type:       r.typ,
						GroupIndex: gi,
					})
				} else if !out.FinalDecision.Matched {
					out.FinalDecision.Matched = true
					out.FinalDecision.RuleID = r.raw.ID
					out.FinalDecision.RuleName = r.raw.Name
					out.FinalDecision.Type = r.typ
					out.FinalDecision.ObserveOnly = r.raw.ObserveOnly
					out.FinalDecision.StatusCode = r.raw.StatusCode
					if out.FinalDecision.StatusCode == 0 {
						out.FinalDecision.StatusCode = config.DefaultCustomBlockStatusCode
					}
					out.FinalDecision.RedirectURL = r.raw.RedirectURL
					out.FinalDecision.PenaltyTTLSec = r.raw.PenaltyTTLSec
					if out.FinalDecision.PenaltyTTLSec == 0 {
						out.FinalDecision.PenaltyTTLSec = config.DefaultCustomPenaltyTTLSec
					}
					out.FinalDecision.MatchedGroupIndex = gi
					out.FinalDecision.MatchedConditions = conds
				}
			}
		}
		out.Traces = append(out.Traces, tr)
	}
	out.Conflicts = DetectConflicts(rawRules)
	return out
}

// Stats returns a snapshot of rule hit counts and totals.
func (e *Engine) Stats() EngineStats {
	st := EngineStats{
		HitsByRule:   make(map[string]int64),
		HitsByAction: make(map[string]int64),
	}
	if e == nil {
		return st
	}
	st.TotalRules = len(e.rules)
	st.Evaluations = e.evaluations.Load()
	for _, r := range e.rules {
		if r.raw.Enabled {
			st.EnabledRules++
		}
		st.HitsByRule[r.raw.ID] = r.hits.Load()
	}
	for k, ctr := range e.actionHits {
		st.HitsByAction[k] = ctr.Load()
	}
	return st
}

// matchRule evaluates groups with OR and conditions within each group with AND.
func matchRule(r *compiledRule, in RequestInput) (int, []string, bool) {
	for gi, g := range r.groups {
		matchedConds := make([]string, 0, len(g.conditions))
		allOK := true
		for _, c := range g.conditions {
			if !matchCondition(c, in) {
				allOK = false
				break
			}
			label := c.field
			if c.key != "" {
				label += "[" + c.key + "]"
			}
			label += " " + c.op
			if c.raw.Value != "" {
				label += " " + c.raw.Value
			} else if len(c.values) > 0 {
				label += " [" + strings.Join(c.values, ",") + "]"
			}
			matchedConds = append(matchedConds, label)
		}
		if allOK {
			return gi, matchedConds, true
		}
	}
	return -1, nil, false
}

func matchCondition(c compiledCondition, in RequestInput) bool {
	if c.field == "ip" && c.op == "cidr" {
		return matchIPCIDR(c, in.ClientIP)
	}
	if c.field == "time" && c.op == "between" {
		return matchTimeBetween(c.timeStartM, c.timeEndM, in.Now)
	}
	if c.field == "body" && (c.op == "gt" || c.op == "lt" || c.op == "between") {
		n := len(in.Body)
		switch c.op {
		case "gt":
			return n > c.numVal
		case "lt":
			return n < c.numVal
		case "between":
			return n >= c.rangeMin && n <= c.rangeMax
		}
	}

	vals, exists := extractFieldValues(c.field, c.key, in)
	switch c.op {
	case "exists":
		return exists
	case "not_exists":
		return !exists
	}
	if !exists && c.op != "neq" && c.op != "not_contains" && c.op != "not_in" {
		return false
	}

	switch c.op {
	case "eq":
		for _, v := range vals {
			for _, target := range c.values {
				if strEqual(v, target, c.raw.IgnoreCase) {
					return true
				}
			}
		}
		return false
	case "neq":
		for _, v := range vals {
			for _, target := range c.values {
				if strEqual(v, target, c.raw.IgnoreCase) {
					return false
				}
			}
		}
		return true
	case "prefix":
		for _, v := range vals {
			for _, target := range c.values {
				if strHasPrefix(v, target, c.raw.IgnoreCase) {
					return true
				}
			}
		}
		return false
	case "contains":
		for _, v := range vals {
			for _, target := range c.values {
				if strContains(v, target, c.raw.IgnoreCase) {
					return true
				}
			}
		}
		return false
	case "not_contains":
		for _, v := range vals {
			for _, target := range c.values {
				if strContains(v, target, c.raw.IgnoreCase) {
					return false
				}
			}
		}
		return true
	case "regex":
		if c.re == nil {
			return false
		}
		for _, v := range vals {
			if c.re.MatchString(v) {
				return true
			}
		}
		return false
	case "in":
		for _, v := range vals {
			for _, target := range c.values {
				if strEqual(v, target, c.raw.IgnoreCase) {
					return true
				}
			}
		}
		return false
	case "not_in":
		for _, v := range vals {
			for _, target := range c.values {
				if strEqual(v, target, c.raw.IgnoreCase) {
					return false
				}
			}
		}
		return true
	case "gt":
		for _, v := range vals {
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > c.numVal {
				return true
			}
		}
		return false
	case "lt":
		for _, v := range vals {
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n < c.numVal {
				return true
			}
		}
		return false
	case "between":
		for _, v := range vals {
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= c.rangeMin && n <= c.rangeMax {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func extractFieldValues(field, key string, in RequestInput) ([]string, bool) {
	switch field {
	case "site":
		if in.SiteID == "" {
			return nil, false
		}
		return []string{in.SiteID}, true
	case "host":
		if in.Host == "" {
			return nil, false
		}
		return []string{in.Host}, true
	case "path":
		return []string{in.Path}, true
	case "method":
		if in.Method == "" {
			return nil, false
		}
		return []string{strings.ToUpper(in.Method)}, true
	case "query":
		if in.Query == nil {
			return nil, false
		}
		vs, ok := in.Query[key]
		return vs, ok
	case "post":
		if in.Post == nil {
			return nil, false
		}
		vs, ok := in.Post[key]
		return vs, ok
	case "header":
		if in.Headers == nil {
			return nil, false
		}
		vs := in.Headers.Values(key)
		return vs, len(vs) > 0
	case "cookie":
		if in.Cookies == nil {
			return nil, false
		}
		v, ok := in.Cookies[key]
		if !ok {
			return nil, false
		}
		return []string{v}, true
	case "body":
		if in.Body == "" {
			return nil, false
		}
		return []string{in.Body}, true
	case "ip":
		if !in.ClientIP.IsValid() {
			return nil, false
		}
		return []string{in.ClientIP.Unmap().String()}, true
	case "geo":
		var out []string
		if in.GeoCountry != "" {
			out = append(out, strings.ToUpper(in.GeoCountry))
		}
		if in.GeoContinent != "" {
			out = append(out, strings.ToUpper(in.GeoContinent))
		}
		return out, len(out) > 0
	case "ja4":
		if in.JA4 == "" {
			return nil, false
		}
		return []string{in.JA4}, true
	case "session":
		if in.SessionID == "" {
			return nil, false
		}
		return []string{in.SessionID}, true
	case "time":
		hhmm := in.Now.Format("15:04")
		return []string{hhmm}, true
	default:
		return nil, false
	}
}

func matchIPCIDR(c compiledCondition, ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	u := ip.Unmap()
	for _, p := range c.prefixes {
		if p.Contains(u) {
			return true
		}
	}
	for _, a := range c.addrs {
		if a == u {
			return true
		}
	}
	for _, rg := range c.ranges {
		if u.Is4() == rg.from.Is4() && u.Compare(rg.from) >= 0 && u.Compare(rg.to) <= 0 {
			return true
		}
	}
	return false
}

func matchTimeBetween(startM, endM int, now time.Time) bool {
	cur := now.Hour()*60 + now.Minute()
	if startM <= endM {
		return cur >= startM && cur <= endM
	}
	// Overnight range (e.g. 22:00-06:00).
	return cur >= startM || cur <= endM
}

func strEqual(a, b string, ignoreCase bool) bool {
	if ignoreCase {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func strHasPrefix(a, b string, ignoreCase bool) bool {
	if ignoreCase {
		return strings.HasPrefix(strings.ToLower(a), strings.ToLower(b))
	}
	return strings.HasPrefix(a, b)
}

func strContains(a, b string, ignoreCase bool) bool {
	if ignoreCase {
		return strings.Contains(strings.ToLower(a), strings.ToLower(b))
	}
	return strings.Contains(a, b)
}

// DetectConflicts finds pairs of enabled rules that share target fields and have opposing actions (17C.8.3 / 20.4).
func DetectConflicts(rules []config.CustomRule) []ConflictReport {
	var out []ConflictReport
	for i := 0; i < len(rules); i++ {
		if !rules[i].Enabled {
			continue
		}
		for j := i + 1; j < len(rules); j++ {
			if !rules[j].Enabled {
				continue
			}
			if !actionsConflict(rules[i].Type, rules[j].Type) {
				continue
			}
			if !scopesOverlap(rules[i].SiteIDs, rules[j].SiteIDs) {
				continue
			}
			shared := sharedConditionFields(rules[i], rules[j])
			if len(shared) == 0 {
				continue
			}
			out = append(out, ConflictReport{
				RuleAID:    rules[i].ID,
				RuleAName:  rules[i].Name,
				RuleAType:  rules[i].Type,
				RuleBID:    rules[j].ID,
				RuleBName:  rules[j].Name,
				RuleBType:  rules[j].Type,
				SharedKeys: shared,
				Summary: fmt.Sprintf("规则 %q (%s) 与 %q (%s) 在字段 [%s] 上存在相反动作",
					rules[i].Name, rules[i].Type, rules[j].Name, rules[j].Type, strings.Join(shared, ", ")),
			})
		}
	}
	return out
}

func isAllowAction(typ string) bool {
	t := strings.ToLower(strings.TrimSpace(typ))
	return t == "whitelist" || t == "allow"
}

func isDenyAction(typ string) bool {
	t := strings.ToLower(strings.TrimSpace(typ))
	return t == "blacklist" || t == "block" || t == "penalty" || t == "challenge" || t == "redirect"
}

func actionsConflict(a, b string) bool {
	return (isAllowAction(a) && isDenyAction(b)) || (isDenyAction(a) && isAllowAction(b))
}

func scopesOverlap(a, b []string) bool {
	if len(a) == 0 || len(b) == 0 {
		return true
	}
	set := make(map[string]bool, len(a))
	for _, s := range a {
		set[s] = true
	}
	for _, s := range b {
		if set[s] {
			return true
		}
	}
	return false
}

func sharedConditionFields(a, b config.CustomRule) []string {
	setA := make(map[string]bool)
	for _, g := range a.ConditionGroups {
		for _, c := range g.Conditions {
			k := strings.ToLower(strings.TrimSpace(c.Field))
			if c.Key != "" {
				k += ":" + strings.ToLower(strings.TrimSpace(c.Key))
			}
			setA[k] = true
		}
	}
	seen := make(map[string]bool)
	var shared []string
	for _, g := range b.ConditionGroups {
		for _, c := range g.Conditions {
			k := strings.ToLower(strings.TrimSpace(c.Field))
			if c.Key != "" {
				k += ":" + strings.ToLower(strings.TrimSpace(c.Key))
			}
			if setA[k] && !seen[k] {
				seen[k] = true
				shared = append(shared, k)
			}
		}
	}
	sort.Strings(shared)
	return shared
}
