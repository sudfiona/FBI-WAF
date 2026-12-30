package rules_test

import (
	"net/http"
	"os"
	"testing"

	"fbiwaf/internal/rules"
	"fbiwaf/internal/tx"
)

func TestURLTransformBundledRules(t *testing.T) {
	body, err := os.ReadFile("../ruleset/rules/25-bypass.conf")
	if err != nil {
		t.Fatal(err)
	}
	e := rules.New(rules.Options{})
	e.Load(map[string]string{"25-bypass.conf": string(body)})
	if errs := e.Stats().Errors; len(errs) != 0 {
		t.Fatal(errs)
	}
	for _, tc := range []struct{ name, payload, rule string }{
		{"unicode xss", "%u003cscript", "102008"},
		{"fullwidth xss", "%uff1cscript", "102008"},
		{"mixed invalid xss", "%zz%3cscript", "102008"},
		{"unicode crlf", "%u000d%u000aLocation:", "113002"},
		{"benign unicode", "%u0068ello+world", ""},
		{"benign malformed", "%zz%41lphabet", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := tx.New()
			tr.Method, tr.Path, tr.RequestURI = "GET", "/", "/"
			tr.Header = http.Header{"Referer": []string{tc.payload}}
			e.Evaluate(tr, 2)
			found := false
			for _, finding := range tr.Finds {
				if finding.RuleID == tc.rule {
					found = true
				}
			}
			if tc.rule == "" {
				if len(tr.Finds) != 0 || tr.Action == "deny" {
					t.Fatalf("benign input gained detection: %+v", tr.Finds)
				}
			} else if !found || tr.Action != "deny" {
				t.Fatalf("want deny with bundled rule %s, action=%s findings=%+v", tc.rule, tr.Action, tr.Finds)
			}
		})
	}
}
