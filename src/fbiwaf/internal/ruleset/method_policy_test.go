package ruleset

import (
	"strings"
	"testing"

	"fbiwaf/internal/rules"
	"fbiwaf/internal/tx"
)

func TestDangerousMethodExactPolicy(t *testing.T) {
	parsed, errs := rules.ParseFile("10-protocol.conf", Load()["10-protocol.conf"])
	if len(errs) != 0 {
		t.Fatal(errs)
	}
	var selected string
	for _, rule := range parsed {
		for _, action := range rule.Actions {
			if action.Name == "id" && action.Arg == "100001" {
				selected = rule.Op.Arg
				if rule.Op.Name != "rx" {
					t.Fatalf("complete-method policy must not depend on substring within: %s", rule.Op.Name)
				}
			}
		}
	}
	if selected == "" {
		t.Fatal("missing rule 100001")
	}
	engine := rules.New(rules.Options{})
	engine.Load(map[string]string{"method.conf": `SecRule REQUEST_METHOD "@rx ` + selected + `" "id:100001,phase:1,deny,status:405"`})
	for _, method := range []string{"TRACE", "TRACK", "TRACKER", "DEBUG", "CONNECT", "trace", "tRaCkEr", "GET", "POST", "T", "CON", "RAC", "", " TRACE", "TRACE ", "TRACEGET", "XCONNECT", "TRACE\n", "GET TRACE"} {
		upper := strings.ToUpper(method)
		want := upper == "TRACE" || upper == "TRACK" || upper == "TRACKER" || upper == "DEBUG" || upper == "CONNECT"
		current := tx.New()
		current.Method = method
		engine.Evaluate(current, 1)
		if (current.RuleID == "100001") != want {
			t.Errorf("method=%q matched=%t want=%t", method, current.RuleID == "100001", want)
		}
	}
}
