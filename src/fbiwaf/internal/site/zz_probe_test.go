package site

// 临时诊断测试：复现「Python-urllib UA 被 403」与「出站分串入站」两处行为，
// 逐条打印 finding（阶段/规则/分数/类型）。诊断完即删，不进入交付。
import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"fbiwaf/internal/rules"
	"fbiwaf/internal/ruleset"
	"fbiwaf/internal/tx"
)

func zzProbe(t *testing.T, ua string) {
	t.Helper()
	eng := rules.New(rules.Options{Paranoia: 2, InboundThreshold: 5, OutboundThreshold: 4, Semantic: true, SemanticMinScore: 4})
	eng.Load(ruleset.Load())

	r := httptest.NewRequest("GET", "http://demo.local/?q=hello", strings.NewReader(""))
	r.Header.Set("User-Agent", ua)
	r.Host = "demo.local"
	tr := tx.New()
	tr.ID = "probe"
	if err := tr.Populate(r, "demo", "", nil, 1<<20); err != nil {
		t.Fatalf("populate: %v", err)
	}

	eng.Evaluate(tr, 1)
	eng.Evaluate(tr, 2)
	eng.EvaluateSemantic(tr)
	fmt.Printf("== UA=%q inbound: score=%d phase12=%d action=%q status=%d\n", ua, tr.Score, tr.PhaseScore(1, 2), tr.Action, tr.Status)
	for _, f := range tr.Findings() {
		fmt.Printf("   - phase=%d %-14s %-8s score=%d msg=%s\n", f.Phase, f.RuleID, f.Type, f.Score, f.Message)
	}

	h := http.Header{}
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Server", "nginx/1.24.0")
	h.Set("X-Powered-By", "PHP/8.2.1")
	tr.Resp = &tx.Response{Status: 200, Header: h, ContentType: "text/html; charset=utf-8", Body: []byte("<html><body>hello</body></html>")}

	eng.Evaluate(tr, 3)
	fmt.Printf("-- after phase3: action=%q phase34=%d total=%d\n", tr.Action, tr.PhaseScore(3, 4), tr.Score)
	eng.Evaluate(tr, 4)
	eng.EvaluateResponseSemantic(tr)
	fmt.Printf("== UA=%q final: action=%q status=%d phase12=%d phase34=%d total=%d\n", ua, tr.Action, tr.Status, tr.PhaseScore(1, 2), tr.PhaseScore(3, 4), tr.Score)
	for _, f := range tr.Findings() {
		fmt.Printf("   - phase=%d %-14s %-8s score=%d msg=%s\n", f.Phase, f.RuleID, f.Type, f.Score, f.Message)
	}
}

func TestZZProbeUA(t *testing.T) {
	zzProbe(t, "Python-urllib/3.12")
	zzProbe(t, "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0")
	zzProbe(t, "curl/8.5")
}
