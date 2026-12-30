package site

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
	"fbiwaf/internal/fusion"
	"fbiwaf/internal/rules"
)

// Keep this fixture on real HTTP connections: a successful response must also
// prove that the original request reached the origin, with its wire URI intact.
func ctlEngineGateway(t *testing.T, body string, fused, semantic bool, response string, cc config.CC) (*Runtime, *httptest.Server, *atomic.Int32) {
	t.Helper()
	calls := new(atomic.Int32)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "text/plain")
		if response != "" {
			_, _ = io.WriteString(w, response)
		} else {
			_, _ = io.WriteString(w, r.RequestURI)
		}
	}))
	t.Cleanup(origin.Close)
	logger, err := audit.New(t.TempDir(), 1, 100, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logger.Close() })
	engine := rules.New(rules.Options{})
	engine.Load(map[string]string{"ctl-engine.conf": body})
	if errs := engine.Stats().Errors; len(errs) != 0 {
		t.Fatal(errs)
	}
	var policy *fusion.Policy
	if fused {
		p := fusion.DefaultPolicy()
		p.EnableSemantic, p.AutoBanTTLSec = semantic, 0
		policy = &p
	}
	cfg := &config.Config{Mode: "block", Rules: config.RuleSet{Semantic: semantic, OutboundSemanticMinScore: 1}, Sites: []config.Site{{ID: "ctl-engine", Domains: []string{"*"}, Upstream: origin.URL, Fusion: policy, CC: cc}}}
	rt := New(cfg, engine, logger)
	t.Cleanup(rt.Close)
	gateway := httptest.NewServer(rt)
	t.Cleanup(gateway.Close)
	gateway.Client().Timeout = 5 * time.Second
	return rt, gateway, calls
}

func ctlEngineExchange(t *testing.T, gateway *httptest.Server, calls *atomic.Int32, uri string, wantStatus int, reachesOrigin bool, wantBody string) int {
	t.Helper()
	before := calls.Load()
	resp, err := gateway.Client().Get(gateway.URL + uri)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	wantCalls := before
	if reachesOrigin {
		wantCalls++
	}
	if err != nil || resp.StatusCode != wantStatus || calls.Load() != wantCalls {
		t.Errorf("uri=%q status=%d want=%d origin=%d want=%d read=%v", uri, resp.StatusCode, wantStatus, calls.Load(), wantCalls, err)
	}
	if reachesOrigin && wantStatus == 200 && resp.StatusCode == 200 && string(got) != wantBody {
		t.Errorf("origin response changed: got=%q want=%q", got, wantBody)
	}
	return resp.StatusCode
}

func TestCtlRuleEngineGatewayAndRuntimeRPC(t *testing.T) {
	requests, blocked, rpcCalls := 0, 0, 0
	defer func() {
		t.Logf("ctl flow gateway requests=%d actual_403=%d runtime_rpc_calls=%d (not mTLS wire)", requests, blocked, rpcCalls)
	}()
	for _, f := range []struct {
		name, actions string
		chain         string
		off           bool
	}{
		{"off_word", "ctl:ruleEngine=Off", "", true},
		{"off_zero", "ctl:ruleEngine=0", "", true},
		{"off_on", "ctl:ruleEngine=Off,ctl:ruleEngine=On", "", false},
		{"zero_one", "ctl:ruleEngine=0,ctl:ruleEngine=1", "", false},
		{"on_off", "ctl:ruleEngine=On,ctl:ruleEngine=Off", "", true},
		// Chain actions are committed child-first, then starter (existing contract).
		{"chain_child_off_root_on", "ctl:ruleEngine=On", "ctl:ruleEngine=Off", false},
		{"chain_child_on_root_off", "ctl:ruleEngine=Off", "ctl:ruleEngine=On", true},
	} {
		for _, phase := range []int{1, 2} {
			for _, fused := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/deny_phase_%d/fusion_%t", f.name, phase, fused), func(t *testing.T) {
					control := fmt.Sprintf(`SecRule REQUEST_URI "@beginsWith /ctl-hit" "id:918400,phase:1,pass,noscore,%s`, f.actions)
					if f.chain != "" {
						control += `,chain"` + "\n" + fmt.Sprintf(`SecRule ARGS:tail "@streq hit" "nolog,%s"`, f.chain)
					} else {
						control += `"`
					}
					// A later rule cannot wake a transaction stopped by an earlier root.
					body := control + "\n" + `SecAction "id:918401,phase:1,pass,noscore,ctl:ruleEngine=On"` + "\n" + fmt.Sprintf(`SecRule ARGS:attack "@streq hit" "id:918402,phase:%d,deny,status:403,severity:'CRITICAL'"`, phase)
					rt, gateway, calls := ctlEngineGateway(t, body, fused, false, "", config.CC{})
					for i, uri := range []string{"/control-before?attack=hit", "/ctl-hit?attack=hit&tail=hit", "/control-after?attack=hit", "/ctl-hit?attack=hit&tail=miss", "/clean?attack=miss"} {
						ctlMatched := i == 1 || (i == 3 && f.chain == "")
						wantBlock := i != 4 && !(ctlMatched && f.off)
						status := 200
						if wantBlock {
							status = 403
						}
						requests++
						if ctlEngineExchange(t, gateway, calls, uri, status, !wantBlock, uri) == 403 {
							blocked++
						}
						if fused {
							h := fusion.HTTPContext{TraceID: fmt.Sprintf("ctl-%d", i), SiteID: "ctl-engine", ClientIP: "192.0.2.55", Method: "GET", URI: uri, Headers: map[string]string{"Host": "test.local"}}
							match := rt.MatchRulesFusion(h)
							final := rt.DetectFusion(context.Background(), h)
							rpcCalls += 2
							wantEvidence, wantMatch, wantFinal := 0, fusion.Allow, fusion.Allow
							if wantBlock {
								wantEvidence, wantMatch, wantFinal = 1, fusion.Observe, fusion.Block
							}
							if len(match.Evidences) != wantEvidence || match.Verdict != wantMatch || len(final.Evidences) != wantEvidence || final.Verdict != wantFinal {
								t.Errorf("uri=%s MatchRulesFusion=%+v DetectFusion=%+v want_block=%t", uri, match, final, wantBlock)
							}
							for _, ev := range append(match.Evidences, final.Evidences...) {
								if ev.Extra["rule_id"] != "918402" {
									t.Errorf("unexpected RPC evidence: %+v", ev)
								}
							}
						}
					}
					gateway.Close()
					if events := rt.Log().Recent(100); len(events) != 5 {
						t.Errorf("gateway request audit count=%d want=5", len(events))
					} else {
						for _, event := range events {
							if event.Status == 403 && (event.RuleID != "918402" || event.Score != 5 || event.ScoreOnly) {
								t.Errorf("deny identity changed: %+v", event)
							}
							if event.Status == 200 && event.Score != 0 {
								t.Errorf("stopped roots leaked score: %+v", event)
							}
						}
					}
					if len(rt.Fusion().Bans()) != 0 {
						t.Error("ctl fixture created IP ban")
					}
				})
			}
		}
	}
}

func TestCtlRuleEngineLegacyResponseRulesAndSemantic(t *testing.T) {
	for _, source := range []string{"phase3", "phase4", "response_semantic"} {
		t.Run(source, func(t *testing.T) {
			body := `SecRule REQUEST_URI "@beginsWith /ctl-hit" "id:918410,phase:1,pass,noscore,ctl:ruleEngine=Off"`
			response := "origin-ok"
			semantic := source == "response_semantic"
			if semantic {
				response = "UNION/**/SELECT/**/password/**/FROM/**/users"
			} else {
				phase := 3
				if source == "phase4" {
					phase = 4
				}
				body += "\n" + fmt.Sprintf(`SecRule RESPONSE_STATUS "@streq 200" "id:918411,phase:%d,deny,status:403,severity:'CRITICAL'"`, phase)
			}
			rt, gateway, calls := ctlEngineGateway(t, body, false, semantic, response, config.CC{})
			ctlEngineExchange(t, gateway, calls, "/control-before", 403, true, "")
			ctlEngineExchange(t, gateway, calls, "/ctl-hit", 200, true, response)
			ctlEngineExchange(t, gateway, calls, "/control-after", 403, true, "")
			gateway.Close()
			if calls.Load() != 3 {
				t.Error("response fixture did not reach origin three times")
			}
			for _, ev := range rt.Log().Recent(20) {
				if ev.URI == "/ctl-hit" && (ev.Status != 200 || ev.Score != 0 || ev.Findings != 1 || ev.RuleID != "918410") {
					t.Errorf("response checks ran after Off: %+v", ev)
				}
			}
			t.Log("response HTTP requests=3 expected_403=2 origin_calls=3")
		})
	}
}

func TestCtlRuleEnginePreservesIndependentModules(t *testing.T) {
	const off = `SecAction "id:918420,phase:1,pass,noscore,ctl:ruleEngine=Off"`
	for _, fused := range []bool{false, true} {
		t.Run(fmt.Sprintf("protocol/fusion_%t", fused), func(t *testing.T) {
			rt, gateway, calls := ctlEngineGateway(t, off, fused, false, "", config.CC{})
			status := 400
			if fused {
				status = 403
			}
			ctlEngineExchange(t, gateway, calls, "/ctl-hit?q=%0d%0a", status, false, "")
			gateway.Close()
			events := rt.Log().Recent(10)
			if len(events) != 1 || events[0].Score < 8 || !strings.Contains(strings.Join(events[0].Types, ","), "protocol") {
				t.Errorf("independent protocol evidence missing: %+v", events)
			}
		})
		t.Run(fmt.Sprintf("CC/fusion_%t", fused), func(t *testing.T) {
			_, gateway, calls := ctlEngineGateway(t, off, fused, false, "", config.CC{Enabled: true, RPS: 1, Burst: 1, WindowSec: 60})
			ctlEngineExchange(t, gateway, calls, "/ctl-hit-first", 200, true, "/ctl-hit-first")
			status := 429
			if fused {
				status = 403
			}
			ctlEngineExchange(t, gateway, calls, "/ctl-hit-second", status, false, "")
		})
	}
	t.Run("fusion_signed_synthetic_ML", func(t *testing.T) {
		rt, gateway, calls := ctlEngineGateway(t, off, true, true, "", config.CC{})
		p := rt.FusionPolicy("ctl-engine")
		p.SemanticMode, p.ObserveThreshold = "high", .2
		if err := rt.Fusion().SetPolicy("ctl-engine", p); err != nil {
			t.Fatal(err)
		}
		cfg := *rt.Config()
		cfg.SemanticModels = map[string]config.SemanticModel{"high": signedSyntheticModel(t, "high")}
		rt.reloadSemanticModelsWithLoader(&cfg, loadSignedSyntheticForTest)
		if states := rt.SemanticModelStatuses(); len(states) != 1 || !states[0].Enabled {
			t.Fatalf("synthetic test candidate not loaded: %+v", states)
		}
		uri := "/?q=raven;ember"
		ctlEngineExchange(t, gateway, calls, uri, 200, true, uri)
		gateway.Close() // Wait for gateway inference and its audit/alert writes.
		gatewayModel := false
		for _, alert := range rt.Fusion().Alerts() {
			if len(modelEvidence(alert.FinalVerdict)) == 1 {
				gatewayModel = true
			}
		}
		if !gatewayModel {
			t.Error("real HTTP gateway lost independent ML evidence")
		}
		final := rt.DetectFusion(context.Background(), fusion.HTTPContext{SiteID: "ctl-engine", ClientIP: "192.0.2.55", Method: "GET", URI: uri})
		evidence := modelEvidence(final)
		if len(evidence) != 1 || evidence[0].Extra["model_mode"] != "high" || evidence[0].Extra["raw_score"] == "" || final.Verdict == fusion.Block {
			t.Errorf("Off affected independent real ML inference: %+v", final)
		}
		for _, ev := range final.Evidences {
			if ev.Source == fusion.ModuleRuleEngine {
				t.Errorf("zero-score ctl became rule evidence: %+v", ev)
			}
		}
		if alerts := rt.Fusion().Alerts(); len(alerts) == 0 {
			t.Error("independent ML observation disappeared")
		}
	})
}
