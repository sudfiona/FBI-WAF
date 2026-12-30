package main

import (
	"fmt"
	"net/http/httptest"
	"strings"

	"fbiwaf/internal/rules"
	"fbiwaf/internal/ruleset"
	"fbiwaf/internal/tx"
)

func newTx(method, target, body, ctype, ua string) *tx.Transaction {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	if ctype != "" {
		r.Header.Set("Content-Type", ctype)
	}
	if ua != "" {
		r.Header.Set("User-Agent", ua)
	}
	t := tx.New()
	_ = t.Populate(r, "dbg", "", nil, 1<<20)
	return t
}

func dump(e *rules.Engine, label string, t *tx.Transaction) {
	t.Finds = nil
	t.Score = 0
	e.Evaluate(t, 1)
	e.Evaluate(t, 2)
	fmt.Printf("== %s ==\n  args=%d score=%d action=%s\n", label, len(t.Args.All), t.Score, t.Action)
	for _, f := range t.Finds {
		fmt.Printf("  - %s %s (%s) score=%d ev=%q\n", f.RuleID, f.Type, f.Message, f.Score, f.Evidence)
	}
}

func main() {
	eng := rules.New(rules.Options{Paranoia: 2, InboundThreshold: 5, OutboundThreshold: 4, Semantic: true, SemanticMinScore: 4})
	eng.Load(ruleset.Load())
	st := eng.Stats()
	fmt.Printf("rules=%d chained=%d\n", st.Rules, st.Chained)
	for _, e := range st.Errors {
		fmt.Println("  parse-error:", e)
	}
	for _, d := range eng.Dump() {
		if strings.Contains(d, "100030") || strings.Contains(d, "100050") || strings.Contains(d, "100051") || strings.Contains(d, "101001") {
			fmt.Println("  rule:", d)
		}
	}

	dump(eng, "UA sqlmap", newTx("GET", "http://demo.local/", "", "", "sqlmap/1.7"))
	dump(eng, "proto json", newTx("POST", "http://demo.local/api", `{"__proto__":{"isAdmin":true}}`, "application/json", "Mozilla/5.0"))
	dump(eng, "proto form", newTx("POST", "http://demo.local/api", "constructor=1", "application/x-www-form-urlencoded", "Mozilla/5.0"))
	dump(eng, "sqli", newTx("GET", "http://demo.local/?id=1%20or%201=1", "", "", "Mozilla/5.0"))
	dump(eng, "xss", newTx("GET", "http://demo.local/?q=%3Cscript%3Ealert(1)%3C/script%3E", "", "", "Mozilla/5.0"))
	dump(eng, "fp base64", newTx("POST", "http://demo.local/img", `{"data":"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8AAAwAB/wD/AL0Iy9kAAAAASUVORK5CYII="}`, "application/json", "curl/7.88.1"))
	dump(eng, "fp graphql", newTx("POST", "http://demo.local/graphql", `{"query":"{ user(id:1){ name } }"}`, "application/json", "curl/7.88.1"))
	dumpResp(eng, "resp base64", newTx("POST", "http://demo.local/img", `{"data":"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8AAAwAB/wD/AL0Iy9kAAAAASUVORK5CYII="}`, "application/json", "curl/7.88.1"))
}

func dumpResp(e *rules.Engine, label string, t *tx.Transaction) {
	e.Evaluate(t, 1)
	e.Evaluate(t, 2)
	e.EvaluateSemantic(t)
	body := `{"method":"POST","path":"/img","body":"x","headers":{}}`
	t.Resp = &tx.Response{Status: 200, Header: map[string][]string{"Content-Type": {"application/json"}}, ContentType: "application/json", Body: []byte(body)}
	e.Evaluate(t, 3)
	e.Evaluate(t, 4)
	e.EvaluateResponseSemantic(t)
	fmt.Printf("== %s (with response) ==\n  score=%d action=%s\n", label, t.Score, t.Action)
	for _, f := range t.Finds {
		fmt.Printf("  - %s %s phase=%d (%s) score=%d ev=%q\n", f.RuleID, f.Type, f.Phase, f.Message, f.Score, f.Evidence)
	}
}
