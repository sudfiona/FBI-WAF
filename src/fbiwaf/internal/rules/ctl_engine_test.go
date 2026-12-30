package rules

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"fbiwaf/internal/tx"
)

func TestCtlEngineStopPhases(t *testing.T) {
	for _, detect := range []bool{false, true} {
		for phase := 1; phase <= 4; phase++ {
			for _, value := range []string{"Off", "0"} {
				t.Run(fmt.Sprintf("detect=%t/phase=%d/%s", detect, phase, value), func(t *testing.T) {
					future := phase + 1
					if future > 4 {
						// No fifth stage exists; verify repeated evaluation of the
						// last supported stage also respects the transaction flag.
						future = phase
					}
					e := New(Options{})
					e.Load(map[string]string{"ctl.conf": fmt.Sprintf(`SecAction "id:stop,phase:%d,ctl:ruleEngine=%s,setvar:tx.finished=yes,severity:CRITICAL"
SecAction "id:next,phase:%d,deny,noscore,setvar:tx.leaked=yes"
SecAction "id:future,phase:%d,deny,noscore,setvar:tx.future=yes"`, phase, value, phase, future)})
					if errs := e.Stats().Errors; len(errs) != 0 {
						t.Fatal(errs)
					}
					tr := tx.New()
					for _, p := range []int{phase, future} {
						if detect {
							e.Detect(tr, p, nil)
						} else {
							e.Evaluate(tr, p)
						}
					}
					if !tr.RuleEngineOff || tr.GetTX("finished") != "yes" || tr.GetTX("leaked") != "" || tr.GetTX("future") != "" || tr.Action != "" || tr.Status != 0 || len(tr.Findings()) != 1 || tr.Score != 5 {
						t.Fatalf("Off lost actions or allowed later rule/score decision: %+v", tr)
					}
				})
			}
		}
	}
}

func TestCtlEngineLastRootSkipsDecision(t *testing.T) {
	e := New(Options{})
	e.Load(map[string]string{"ctl.conf": `SecAction "id:last,phase:2,ctl:ruleEngine=Off,severity:CRITICAL,setvar:tx.finished=yes"`})
	tr := tx.New()
	e.Evaluate(tr, 2)
	if !tr.RuleEngineOff || tr.Action != "" || tr.Status != 0 || tr.Score != 5 || tr.GetTX("finished") != "yes" || tr.GetTX("inbound_anomaly_score") != "" {
		t.Fatalf("last Off still ran decide: %+v", tr)
	}
}

func TestCtlEngineActionOrder(t *testing.T) {
	for _, detect := range []bool{false, true} {
		for _, test := range []struct {
			name, actions string
			off           bool
		}{
			{"off-on", "ctl:ruleEngine=Off,ctl:ruleEngine=On", false},
			{"zero-one", "ctl:ruleEngine=0,ctl:ruleEngine=1", false},
			{"list-off-on", "ctl:' ruleEngine = off , RULEENGINE = 1 '", false},
			{"on-off", "ctl:ruleEngine=On,ctl:ruleEngine=Off", true},
			{"list-on-zero", "ctl:'ruleEngine=1,ruleEngine=0'", true},
		} {
			t.Run(fmt.Sprintf("detect=%t/%s", detect, test.name), func(t *testing.T) {
				e := chainEngine(t, `SecAction "id:control,phase:2,noscore,`+test.actions+`,setvar:tx.finished=yes"`+"\n"+`SecAction "id:guard,phase:2,noscore,deny,status:451,setvar:tx.guard=yes"`)
				tr := tx.New()
				if detect {
					e.Detect(tr, 2, nil)
				} else {
					e.Evaluate(tr, 2)
				}
				if tr.RuleEngineOff != test.off || tr.GetTX("finished") != "yes" || (tr.GetTX("guard") == "yes") == test.off || (tr.Action == "deny") == test.off {
					t.Fatalf("ordered actions: %+v", tr)
				}
			})
		}
	}
}

func TestCtlEngineChainOrderAndFailure(t *testing.T) {
	for _, detect := range []bool{false, true} {
		for _, rootOff := range []bool{false, true} {
			for _, match := range []bool{false, true} {
				t.Run(fmt.Sprintf("detect=%t/rootOff=%t/match=%t", detect, rootOff, match), func(t *testing.T) {
					root, child := "On", "Off"
					if rootOff {
						root, child = child, root
					}
					e := chainEngine(t, fmt.Sprintf(`SecAction "id:root,phase:2,noscore,chain,ctl:ruleEngine=%s,setvar:tx.root=yes"
SecRule ARGS:q "@streq hit" "ctl:ruleEngine=%s,setvar:tx.child=yes"
SecAction "id:guard,phase:2,noscore,deny,status:451,setvar:tx.guard=yes"`, root, child))
					tr := tx.New()
					if match {
						tr.Args.Add("q", "hit", "get")
					}
					if detect {
						e.Detect(tr, 2, nil)
					} else {
						e.Evaluate(tr, 2)
					}
					wantOff := match && rootOff
					if tr.RuleEngineOff != wantOff || (tr.GetTX("root") == "yes") != match || (tr.GetTX("child") == "yes") != match || (tr.GetTX("guard") == "yes") == wantOff {
						t.Fatalf("chain completion/order: %+v", tr)
					}
				})
			}
		}
	}
}

func TestCtlEngineEntryAndExistingDecision(t *testing.T) {
	e := chainEngine(t, `SecAction "id:wake,phase:2,noscore,ctl:ruleEngine=On,setvar:tx.leak=yes"`)
	for _, detect := range []bool{false, true} {
		tr := tx.New()
		tr.RuleEngineOff, tr.Action, tr.Status, tr.RuleID = true, "deny", 451, "previous"
		tr.AddFinding(tx.Finding{RuleID: "previous", Score: 8, Phase: 1})
		calls := 0
		if detect {
			e.Detect(tr, 2, func(_, _ string) bool { calls++; return true })
		} else {
			e.Evaluate(tr, 2)
		}
		if !tr.RuleEngineOff || calls != 0 || tr.Action != "deny" || tr.Status != 451 || tr.RuleID != "previous" || tr.GetTX("leak") != "" || len(tr.Findings()) != 1 {
			t.Fatalf("disabled entry altered existing decision: %+v calls=%d", tr, calls)
		}
	}
	for _, action := range []string{"deny", "drop", "allow"} {
		e := chainEngine(t, `SecAction "id:stop,phase:2,noscore,`+action+`,status:451,ctl:ruleEngine=Off,setvar:tx.finished=yes"`)
		tr := tx.New()
		e.Detect(tr, 2, nil)
		if tr.Action != action || tr.Status != 451 || tr.GetTX("finished") != "yes" || !tr.RuleEngineOff {
			t.Fatalf("Off erased current action: %+v", tr)
		}
	}
}

func TestCtlEngineSemanticEntrypoints(t *testing.T) {
	e := New(Options{Semantic: true, SemanticMinScore: 1})
	for _, response := range []bool{false, true} {
		for _, off := range []bool{false, true} {
			t.Run(fmt.Sprintf("response=%t/off=%t", response, off), func(t *testing.T) {
				tr := tx.New()
				tr.RuleEngineOff = off
				tr.Args.Add("q", "1 UNION SELECT password FROM users--", "get")
				tr.Resp = &tx.Response{Header: http.Header{}, Body: []byte(strings.Repeat("<?php eval($_POST['cmd']); ?>", 2))}
				if response {
					e.EvaluateResponseSemantic(tr)
				} else {
					e.EvaluateSemantic(tr)
				}
				if (len(tr.Findings()) == 0) != off {
					t.Fatalf("semantic gate response=%t: %+v", response, tr.Findings())
				}
				if off && (tr.Action != "" || tr.Status != 0 || tr.Score != 0) {
					t.Fatalf("disabled semantic changed decision: %+v", tr)
				}
			})
		}
	}
}
