package customrules

import (
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"fbiwaf/internal/config"
)

func TestCustomRulesAndOrEvaluationAndAllFields(t *testing.T) {
	rules := []config.CustomRule{
		{
			ID:      "r-and-or",
			Name:    "AND-OR Combo",
			Enabled: true,
			Type:    "block",
			Order:   10,
			ConditionGroups: []config.CustomConditionGroup{
				{
					// Group 0: Host contains example AND Path prefix /admin AND Header X-Debug exists
					Conditions: []config.CustomCondition{
						{Field: "host", Op: "contains", Value: "example.com", IgnoreCase: true},
						{Field: "path", Op: "prefix", Value: "/admin"},
						{Field: "header", Key: "X-Debug", Op: "exists"},
					},
				},
				{
					// Group 1 (OR): Method in [POST,PUT] AND Query token not_exists AND IP in CIDR
					Conditions: []config.CustomCondition{
						{Field: "method", Op: "in", Values: []string{"POST", "PUT"}},
						{Field: "query", Key: "token", Op: "not_exists"},
						{Field: "ip", Op: "cidr", Values: []string{"198.51.100.0/24"}},
					},
				},
			},
			StatusCode: 451,
		},
		{
			ID:      "r-ja4-geo-time",
			Name:    "JA4 + Geo + Body + Time",
			Enabled: true,
			Type:    "penalty",
			Order:   20,
			ConditionGroups: []config.CustomConditionGroup{
				{
					Conditions: []config.CustomCondition{
						{Field: "ja4", Op: "eq", Value: "t13d1516h2_8daaf6152771_b0da82dd1658"},
						{Field: "geo", Op: "in", Values: []string{"CN", "AS"}},
						{Field: "body", Op: "gt", Value: "5"},
						{Field: "time", Op: "between", Value: "22:00-06:00"},
						{Field: "cookie", Key: "sid", Op: "regex", Value: `^bot-[0-9]+$`},
					},
				},
			},
			PenaltyTTLSec: 120,
		},
	}

	eng, err := New(rules)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Match Group 0
	hdr := http.Header{}
	hdr.Set("X-Debug", "1")
	res := eng.Evaluate(RequestInput{
		SiteID:  "s1",
		Host:    "API.EXAMPLE.COM",
		Path:    "/admin/users",
		Method:  "GET",
		Headers: hdr,
	})
	if !res.Matched || res.RuleID != "r-and-or" || res.MatchedGroupIndex != 0 || res.StatusCode != 451 {
		t.Fatalf("expected group 0 match with 451, got %+v", res)
	}

	// Match Group 1 (OR)
	res = eng.Evaluate(RequestInput{
		SiteID:   "s1",
		Host:     "other.test",
		Path:     "/submit",
		Method:   "POST",
		Query:    url.Values{},
		ClientIP: netip.MustParseAddr("198.51.100.42"),
	})
	if !res.Matched || res.RuleID != "r-and-or" || res.MatchedGroupIndex != 1 {
		t.Fatalf("expected group 1 match, got %+v", res)
	}

	// Match Rule 2 (overnight time 23:30)
	res = eng.Evaluate(RequestInput{
		SiteID:       "s1",
		Host:         "other.test",
		Path:         "/api",
		Method:       "POST",
		Body:         "payload-12345",
		GeoCountry:   "CN",
		GeoContinent: "AS",
		JA4:          "t13d1516h2_8daaf6152771_b0da82dd1658",
		Cookies:      map[string]string{"sid": "bot-99"},
		Now:          time.Date(2026, 12, 24, 23, 30, 0, 0, time.UTC),
	})
	if !res.Matched || res.RuleID != "r-ja4-geo-time" || res.Type != "penalty" || res.PenaltyTTLSec != 120 {
		t.Fatalf("expected rule 2 penalty match, got %+v", res)
	}

	// Non-match outside time window (12:00)
	res = eng.Evaluate(RequestInput{
		SiteID:       "s1",
		Host:         "other.test",
		Path:         "/api",
		Method:       "POST",
		Body:         "payload-12345",
		GeoCountry:   "CN",
		JA4:          "t13d1516h2_8daaf6152771_b0da82dd1658",
		Cookies:      map[string]string{"sid": "bot-99"},
		Now:          time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC),
	})
	if res.Matched {
		t.Fatalf("expected no match at 12:00, got %+v", res)
	}
}

func TestValidationReDoSAndOpenRedirect(t *testing.T) {
	// Nested quantifier ReDoS must be rejected.
	err := config.ValidateCustomRules([]config.CustomRule{{
		ID:      "bad-redos",
		Name:    "ReDoS",
		Enabled: true,
		Type:    "block",
		ConditionGroups: []config.CustomConditionGroup{{
			Conditions: []config.CustomCondition{{Field: "path", Op: "regex", Value: `(a+)+$`}},
		}},
	}})
	if err == nil || !strings.Contains(err.Error(), "ReDoS") {
		t.Fatalf("expected ReDoS rejection, got %v", err)
	}

	// Protocol-relative open redirect must be rejected.
	err = config.ValidateCustomRules([]config.CustomRule{{
		ID:          "bad-redir-1",
		Name:        "OpenRedir1",
		Enabled:     true,
		Type:        "redirect",
		RedirectURL: "//evil.example/phish",
		ConditionGroups: []config.CustomConditionGroup{{
			Conditions: []config.CustomCondition{{Field: "path", Op: "eq", Value: "/go"}},
		}},
	}})
	if err == nil {
		t.Fatalf("expected protocol-relative redirect rejection")
	}

	// External redirect without allowlist must be rejected.
	err = config.ValidateCustomRules([]config.CustomRule{{
		ID:          "bad-redir-2",
		Name:        "OpenRedir2",
		Enabled:     true,
		Type:        "redirect",
		RedirectURL: "https://evil.example/login",
		ConditionGroups: []config.CustomConditionGroup{{
			Conditions: []config.CustomCondition{{Field: "path", Op: "eq", Value: "/go"}},
		}},
	}})
	if err == nil {
		t.Fatalf("expected external redirect without allowlist rejection")
	}

	// External redirect WITH matching allowlist must pass.
	err = config.ValidateCustomRules([]config.CustomRule{{
		ID:                   "good-redir",
		Name:                 "AllowedRedir",
		Enabled:              true,
		Type:                 "redirect",
		RedirectURL:          "https://sso.example.com/login",
		RedirectAllowedHosts: []string{"sso.example.com"},
		ConditionGroups: []config.CustomConditionGroup{{
			Conditions: []config.CustomCondition{{Field: "path", Op: "eq", Value: "/go"}},
		}},
	}})
	if err != nil {
		t.Fatalf("expected allowed external redirect to pass, got %v", err)
	}
}

func TestSandboxTestNonMutationAndConflictDetection(t *testing.T) {
	rules := []config.CustomRule{
		{
			ID:      "allow-admin",
			Name:    "Allow Admin",
			Enabled: true,
			Type:    "whitelist",
			Order:   1,
			ConditionGroups: []config.CustomConditionGroup{{
				Conditions: []config.CustomCondition{{Field: "path", Op: "prefix", Value: "/admin"}},
			}},
		},
		{
			ID:      "block-admin",
			Name:    "Block Admin",
			Enabled: true,
			Type:    "blacklist",
			Order:   2,
			ConditionGroups: []config.CustomConditionGroup{{
				Conditions: []config.CustomCondition{{Field: "path", Op: "prefix", Value: "/admin"}},
			}},
		},
	}
	eng, err := New(rules)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	sb := eng.SandboxTest(RequestInput{SiteID: "s1", Path: "/admin/panel"})
	if !sb.FinalDecision.Matched || sb.FinalDecision.RuleID != "allow-admin" {
		t.Fatalf("expected whitelist to win, got %+v", sb.FinalDecision)
	}
	if len(sb.Conflicts) != 1 {
		t.Fatalf("expected 1 conflict report, got %d", len(sb.Conflicts))
	}
	// Sandbox must NOT mutate live evaluation/hit counters.
	st := eng.Stats()
	if st.Evaluations != 0 || st.HitsByRule["allow-admin"] != 0 {
		t.Fatalf("sandbox mutated live stats: %+v", st)
	}
}

func TestPenaltyTableTTLCapIPv6AndConcurrency(t *testing.T) {
	pt := NewPenaltyTable(2)
	t0 := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)

	// IPv6 /64 aggregation: two addresses in same /64 map to same penalty entry.
	ip6a := netip.MustParseAddr("2001:db8:1:2::1")
	ip6b := netip.MustParseAddr("2001:db8:1:2::9999")
	if !pt.Add(ip6a, "s1", "r1", "PenaltyRule", 60*time.Second, t0) {
		t.Fatalf("expected add ip6a to succeed")
	}
	if e, ok := pt.Check(ip6b, "s1", t0.Add(10*time.Second)); !ok || e.RuleID != "r1" {
		t.Fatalf("expected ip6b in same /64 to be penalized, got %+v ok=%v", e, ok)
	}

	// Second distinct IP fills cap=2.
	if !pt.Add(netip.MustParseAddr("203.0.113.1"), "s1", "r1", "PenaltyRule", 60*time.Second, t0) {
		t.Fatalf("expected second entry to succeed")
	}
	// Third entry exceeds cap=2 -> rejected (no silent eviction).
	if pt.Add(netip.MustParseAddr("203.0.113.2"), "s1", "r1", "PenaltyRule", 60*time.Second, t0) {
		t.Fatalf("expected third entry to fail due to hard cap")
	}
	if st := pt.Stats(t0); st.CapReachedTotal != 1 || st.ActivePenalties != 2 {
		t.Fatalf("unexpected cap stats: %+v", st)
	}

	// After TTL expires, Check returns false and new entry can be added.
	if _, ok := pt.Check(ip6b, "s1", t0.Add(61*time.Second)); ok {
		t.Fatalf("expected expired penalty to be inactive")
	}

	// Unban removes remaining entry.
	if n := pt.Unban("s1", "203.0.113.1"); n != 1 {
		t.Fatalf("expected 1 unbanned, got %d", n)
	}

	// Concurrency smoke test under -race.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			ip := netip.MustParseAddr("198.51.100.1")
			for j := 0; j < 20; j++ {
				pt.Add(ip, "s1", "r1", "PenaltyRule", time.Minute, t0.Add(120*time.Second))
				_, _ = pt.Check(ip, "s1", t0.Add(125*time.Second))
				_ = pt.List("s1", t0.Add(125*time.Second))
			}
		}(i)
	}
	wg.Wait()
}
