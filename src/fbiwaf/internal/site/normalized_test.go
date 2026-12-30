package site

import (
	"context"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"fbiwaf/internal/cc"
	"fbiwaf/internal/fusion"
	"fbiwaf/internal/tx"
)

func normalizedRPC(rt *Runtime, uri string) fusion.FinalVerdict {
	return rt.DetectFusion(context.Background(), fusion.HTTPContext{TraceID: tx.NewID(), SiteID: "test", ClientIP: "192.0.2.1", Method: http.MethodPost, URI: uri, RawPath: "/", Headers: map[string]string{"Host": "test.local"}, RawBody: []byte("a=b")})
}

func TestNormalizedGatewayAndRPC(t *testing.T) {
	for _, tc := range []struct {
		name, mode, uri string
		observe         bool
		want            fusion.Verdict
		status, calls   int
	}{
		{"clean", "block", "/", false, fusion.Allow, 200, 1},
		{"observe_attack", "block", "/?test=bad", true, fusion.Observe, 200, 1},
		{"block_attack", "block", "/?test=bad", false, fusion.Block, 403, 0},
		{"monitor_attack", "monitor", "/?test=bad", false, fusion.Observe, 200, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := fusion.PlanPolicy()
			p.ObserveOnly = tc.observe
			p.AutoBanTTLSec = 0
			rt, calls, _ := gatewayFixture(t, &p, tc.mode, "reverse_proxy", []byte("upstream-ok"))
			w := gatewayRequest(rt, tc.uri)
			if w.Code != tc.status || *calls != tc.calls {
				t.Fatalf("gateway status=%d calls=%d body=%q", w.Code, *calls, w.Body.String())
			}
			ev := rt.Log().Recent(1)
			if len(ev) != 1 || ev[0].FinalVerdict != tc.want.String() || ev[0].DecisionProfile != fusion.DecisionProfileNormalizedV1 {
				t.Fatalf("gateway final audit=%+v", ev)
			}
			f := normalizedRPC(rt, tc.uri)
			if f.Verdict != tc.want {
				t.Fatalf("RPC differs from gateway: %+v", f)
			}
			for _, src := range []fusion.Source{fusion.ModuleRuleEngine, fusion.ModuleCMSHarden, fusion.ModuleSemanticEngine} {
				if f.ModuleStatuses[src] != fusion.ModuleSuccess {
					t.Fatalf("source %d not executed: %+v", src, f)
				}
			}
			if math.Abs(f.ExecutedWeight-.8) > 1e-9 {
				t.Fatalf("no CC detector must not claim clean weight: %+v", f)
			}
			if tc.name == "clean" && (f.Score != 0 || f.Confidence != 1) {
				t.Fatalf("clean score/confidence: %+v", f)
			}
			if len(rt.Fusion().Bans()) != 0 {
				t.Fatal("disabled autoban produced ban")
			}
		})
	}
}

func TestNormalizedRulePanicIsNotClean(t *testing.T) {
	p := fusion.PlanPolicy()
	p.ObserveOnly = false
	p.AutoBanTTLSec = 0
	p.EnableSemantic = false
	rt, calls, _ := gatewayFixture(t, &p, "block", "reverse_proxy", []byte("upstream-ok"))
	rt.ruleDetect = func(tr *tx.Transaction, _ int, _ func(string, string) bool) {
		tr.AddFinding(tx.Finding{Score: 100, Severity: "CRITICAL", Message: "partial"})
		panic("private panic")
	}
	w := gatewayRequest(rt, "/")
	if w.Code != 200 || *calls != 1 {
		t.Fatalf("panic blocked upstream: %d calls=%d", w.Code, *calls)
	}
	f := normalizedRPC(rt, "/")
	if f.Verdict != fusion.Observe || f.ModuleStatuses[fusion.ModuleRuleEngine] != fusion.ModuleError || f.ModuleStatuses[fusion.ModuleCMSHarden] != fusion.ModuleError || f.ExecutedWeight != 0 || len(f.Evidences) != 0 {
		t.Fatalf("panic misrepresented: %+v", f)
	}
}

func TestNormalizedCCObservationNoBanAndNoChallengeShortcut(t *testing.T) {
	p := fusion.PlanPolicy()
	p.EnableRuleEngine = false
	p.EnableCMSHarden = false
	p.EnableSemantic = false
	p.ModuleWeightMap = map[fusion.Source]float64{fusion.ModuleBotCC: 1}
	rt, calls, _ := gatewayFixture(t, &p, "block", "reverse_proxy", []byte("upstream-ok"))
	s := rt.Sites()[0]
	s.Cfg.CC.Enabled = true
	s.Cfg.CC.Challenge = true
	s.ccm = cc.New(cc.Config{RPS: 1, Burst: 1, AutoBan: time.Minute})
	for i := 0; i < 8; i++ {
		if w := gatewayRequest(rt, "/"); w.Code != 200 {
			t.Fatalf("CC escaped final decision: %d body=%q", w.Code, w.Body.String())
		}
	}
	f := normalizedRPC(rt, "/")
	if f.Verdict != fusion.Observe || f.ModuleStatuses[fusion.ModuleBotCC] != fusion.ModuleSuccess || len(f.Evidences) == 0 {
		t.Fatalf("CC not observed: %+v", f)
	}
	if *calls != 8 || len(s.ccm.ListBans()) != 0 || len(rt.Fusion().Bans()) != 0 {
		t.Fatal("observation blocked or installed automatic ban")
	}
	// Enforcement still cannot skip semantic degradation via a CC challenge.
	p.ObserveOnly = false
	if err := rt.Fusion().SetPolicy("test", p); err != nil {
		t.Fatal(err)
	}
	f = normalizedRPC(rt, "/")
	if f.Verdict != fusion.Observe || f.Score >= p.BlockThreshold || !strings.Contains(strings.Join(f.Diagnostics, ";"), "semantic_missing_score_capped") {
		t.Fatalf("missing semantic was not capped: %+v", f)
	}
	if w := gatewayRequest(rt, "/"); w.Code != 200 {
		t.Fatalf("CC response bypassed merger: %d", w.Code)
	}
	// With semantic execution available a conflict still wins over CC's high
	// score; only the final, conflict-free BLOCK may reject the HTTP request.
	p.EnableSemantic = true
	if err := rt.Fusion().SetPolicy("test", p); err != nil {
		t.Fatal(err)
	}
	for _, conflict := range []bool{true, false} {
		err := rt.Fusion().Register(fusion.ModuleSemanticEngine, func(_ context.Context, h fusion.HTTPContext) (fusion.Result, error) {
			v := normalizedClean(h.TraceID, fusion.ModuleSemanticEngine)
			v.Conflict = conflict
			return v, nil
		}, fusion.ModuleOptions{})
		if err != nil {
			t.Fatal(err)
		}
		w := gatewayRequest(rt, "/")
		want := 403
		if conflict {
			want = 200
		}
		if w.Code != want {
			t.Fatalf("CC did not honor final conflict=%t: status=%d want=%d", conflict, w.Code, want)
		}
	}
}

func TestNormalizedModuleRiskConfidenceAndRuleSeparation(t *testing.T) {
	findings := []tx.Finding{{Score: 5, Severity: "HIGH", File: "rules", Type: "sqli", Message: "deterministic SQL rule"}, {Score: 9, Severity: "MEDIUM", File: "cms", Type: "cms", Message: "generic pattern"}}
	rule := normalizedFindingResult("trace", fusion.ModuleRuleEngine, findings)
	cms := normalizedFindingResult("trace", fusion.ModuleCMSHarden, findings)
	if rule.Score != .5 || rule.Confidence != .92 || !rule.CriticalConfirmed || len(rule.Evidences) != 1 || cms.Score != .9 || cms.CriticalConfirmed || len(cms.Evidences) != 1 {
		t.Fatalf("separation/score: rule=%+v cms=%+v", rule, cms)
	}
	p := fusion.PlanPolicy()
	rt, _, _ := gatewayFixture(t, &p, "block", "reverse_proxy", []byte("ok"))
	res, err := rt.detectSemantic(context.Background(), fusion.HTTPContext{TraceID: "syntax", URI: "/?q=1%20UNION%20SELECT%20password%20FROM%20users"})
	if err != nil || res.Status != fusion.ModuleSuccess || res.Score <= 0 || res.CriticalConfirmed {
		t.Fatalf("semantic contract: %+v err=%v", res, err)
	}
	res, err = rt.detectSemantic(context.Background(), fusion.HTTPContext{TraceID: "cut", URI: "/", BodyTruncated: true})
	if err != nil || res.Status == fusion.ModuleSuccess {
		t.Fatalf("truncated semantic invented clean success: %+v %v", res, err)
	}
}

func TestNormalizedDisabledRulesAreSkipped(t *testing.T) {
	p := fusion.PlanPolicy()
	p.EnableRuleEngine = false
	p.EnableCMSHarden = false
	rt, _, _ := gatewayFixture(t, &p, "block", "reverse_proxy", []byte("ok"))
	req := httptest.NewRequest("GET", "http://test.local/", nil)
	tr := tx.New()
	for _, res := range rt.normalizedRules(req, tr, p) {
		if res.Status != fusion.ModuleSkipped {
			t.Fatalf("disabled detector claimed success: %+v", res)
		}
	}
}

func TestNormalizedMatchRulesRPCStatusAndScore(t *testing.T) {
	p := fusion.PlanPolicy()
	rt, _, _ := gatewayFixture(t, &p, "block", "reverse_proxy", []byte("ok"))
	h := fusion.HTTPContext{TraceID: "match", SiteID: "test", ClientIP: "192.0.2.1", Method: "GET", URI: "/?test=bad", Headers: map[string]string{"Host": "test.local"}}
	if got := rt.MatchRulesFusion(h); got.Status != fusion.ModuleSuccess || got.Score != .5 || got.Confidence != .92 || !got.CriticalConfirmed {
		t.Fatalf("bad rule aggregation: %+v", got)
	}
	h.URI = "/"
	if got := rt.MatchRulesFusion(h); got.Status != fusion.ModuleSuccess || got.Score != 0 || got.Verdict != fusion.Allow {
		t.Fatalf("bad clean aggregation: %+v", got)
	}
	rt.ruleDetect = func(*tx.Transaction, int, func(string, string) bool) { panic("failure") }
	if got := rt.MatchRulesFusion(h); got.Status != fusion.ModuleError || got.CriticalConfirmed || len(got.Evidences) != 0 {
		t.Fatalf("panic claimed clean: %+v", got)
	}
}

func TestNormalizedBypassAuditsFinalReason(t *testing.T) {
	for _, mode := range []string{"off", "block"} {
		t.Run(mode, func(t *testing.T) {
			p := fusion.PlanPolicy()
			p.SiteWhitelistPath = []string{"/"}
			rt, calls, _ := gatewayFixture(t, &p, mode, "reverse_proxy", []byte("ok"))
			rt.ruleDetect = func(*tx.Transaction, int, func(string, string) bool) { t.Fatal("bypass executed rules") }
			if w := gatewayRequest(rt, "/"); w.Code != 200 || *calls != 1 {
				t.Fatalf("bypass status=%d calls=%d", w.Code, *calls)
			}
			if ev := rt.Log().Recent(1); len(ev) != 1 || ev[0].FinalVerdict != "ALLOW" {
				t.Fatalf("bypass missing final audit: %+v", ev)
			}
		})
	}
}

func TestNormalizedBanRequiresCommittedDecisionEvidence(t *testing.T) {
	for _, failureMode := range []string{"healthy", "limit", "preserve_business"} {
		t.Run(failureMode, func(t *testing.T) {
			p := fusion.PlanPolicy()
			p.ObserveOnly = false
			rt, calls, _ := gatewayFixture(t, &p, "block", "reverse_proxy", []byte("ok"))
			// A detection-only RPC must not create an HTTP enforcement side effect.
			if f := normalizedRPC(rt, "/?test=bad"); f.Verdict != fusion.Block {
				t.Fatalf("RPC expected BLOCK: %+v", f)
			}
			if len(rt.Fusion().Bans()) != 0 {
				t.Fatal("RPC created automatic ban")
			}
			if failureMode != "healthy" {
				rt.Config().Evidence.FailureMode = failureMode
				if err := rt.EvidenceJournal().Close(); err != nil {
					t.Fatal(err)
				}
			}
			w := gatewayRequest(rt, "/?test=bad")
			wantStatus := 403
			wantBans := 1
			if failureMode != "healthy" {
				wantBans = 0
			}
			if failureMode == "limit" {
				wantStatus = 503
			}
			if w.Code != wantStatus || *calls != 0 || len(rt.Fusion().Bans()) != wantBans {
				t.Fatalf("status=%d calls=%d bans=%+v", w.Code, *calls, rt.Fusion().Bans())
			}
		})
	}
}

func TestNormalizedRPCDoesNotTrustDecodedPathForWhitelist(t *testing.T) {
	p := fusion.PlanPolicy()
	p.ObserveOnly = false
	p.SiteWhitelistPath = []string{"/trusted"}
	p.AutoBanTTLSec = 0
	rt, _, _ := gatewayFixture(t, &p, "block", "reverse_proxy", []byte("ok"))
	f := rt.DetectFusion(context.Background(), fusion.HTTPContext{TraceID: "mismatch", SiteID: "test", ClientIP: "192.0.2.1", Method: "GET", URI: "/?test=bad", RawPath: "/trusted"})
	if f.Verdict != fusion.Block {
		t.Fatalf("untrusted raw path bypassed wire URI rules: %+v", f)
	}
}

func TestNormalizedACLRejectDoesNotEscalateToIPBan(t *testing.T) {
	for _, kind := range []string{"method", "ua"} {
		t.Run(kind, func(t *testing.T) {
			p := fusion.PlanPolicy()
			p.ObserveOnly = false
			rt, calls, _ := gatewayFixture(t, &p, "block", "reverse_proxy", []byte("ok"))
			cfg := rt.Config()
			if kind == "method" {
				cfg.ACL.MethodDeny = []string{"DELETE"}
			} else {
				cfg.ACL.UABlacklist = []string{"blocked-agent"}
			}
			request := func(method, ua string) *httptest.ResponseRecorder {
				q := httptest.NewRequest(method, "http://test.local/", nil)
				q.RemoteAddr = "192.0.2.1:12345"
				q.Header.Set("User-Agent", ua)
				w := httptest.NewRecorder()
				rt.ServeHTTP(w, q)
				return w
			}
			method, ua := "GET", "ordinary-browser"
			if kind == "method" {
				method = "DELETE"
			} else {
				ua = "blocked-agent"
			}
			if w := request(method, ua); w.Code != 403 || *calls != 0 {
				t.Fatalf("ACL request status=%d calls=%d", w.Code, *calls)
			}
			if len(rt.Fusion().Bans()) != 0 || len(rt.CCBans()) != 0 {
				t.Fatal("ACL rejection expanded into IP ban")
			}
			if w := request("GET", "ordinary-browser"); w.Code != 200 || *calls != 1 {
				t.Fatalf("legitimate followup blocked: status=%d calls=%d", w.Code, *calls)
			}
		})
	}
}
