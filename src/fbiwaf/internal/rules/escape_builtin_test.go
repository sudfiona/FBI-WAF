package rules_test

import (
	"net/http"
	"os"
	"testing"

	"fbiwaf/internal/rules"
	"fbiwaf/internal/tx"
)

func TestEscapeTransformBundledRules(t *testing.T) {
	body, err := os.ReadFile("../ruleset/rules/25-bypass.conf")
	if err != nil {
		t.Fatal(err)
	}
	e := rules.New(rules.Options{})
	e.Load(map[string]string{"25-bypass.conf": string(body)})
	if errs := e.Stats().Errors; len(errs) != 0 {
		t.Fatal(errs)
	}
	for _, tc := range []struct {
		name, input string
		deny        bool
	}{
		{"octal", `\74script`, true},
		{"fullwidth", `\uff1cscript`, true},
		{"unknown escape", `<scr\ipt`, true},
		{"ordinary octal", `\150ello`, false},
		{"unsupported uppercase hex", `\X3cscript`, false},
		{"single pass", `\\x3cscript`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := tx.New()
			tr.Method, tr.Path, tr.RequestURI = "GET", "/", "/"
			tr.Header = http.Header{"Referer": []string{tc.input}}
			e.Evaluate(tr, 2)
			if tc.deny {
				found := false
				for _, f := range tr.Finds {
					if f.RuleID == "102008" {
						found = true
					}
				}
				if !found || tr.Action != "deny" {
					t.Fatalf("expected bundled102008 deny, action=%s findings=%+v", tr.Action, tr.Finds)
				}
			} else if len(tr.Finds) != 0 || tr.Action == "deny" {
				t.Fatalf("benign or single-pass input gained deny: %+v", tr.Finds)
			}
		})
	}
}
