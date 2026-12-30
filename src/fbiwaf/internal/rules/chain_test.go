package rules

import (
	"reflect"
	"testing"

	"fbiwaf/internal/tx"
)

func chainEngine(t *testing.T, source string) *Engine {
	t.Helper()
	e := New(Options{InboundThreshold: 100, OutboundThreshold: 100})
	e.Load(map[string]string{"chain.conf": source})
	if errors := e.Stats().Errors; len(errors) != 0 {
		t.Fatal(errors)
	}
	return e
}

func TestChainRequiresEveryCondition(t *testing.T) {
	source := `SecRule REQUEST_METHOD "@streq POST" "id:chain-root,phase:2,deny,status:406,severity:CRITICAL,setvar:tx.root=1,chain"
SecRule ARGS:middle "@streq yes" "setvar:tx.middle=1,chain"
SecRule ARGS:last "@streq yes" "setvar:tx.last=1"`
	for _, mode := range []string{"evaluate", "detect"} {
		for _, test := range []struct {
			name, method, middle, last string
			matched                    bool
		}{
			{"all", "POST", "yes", "yes", true},
			{"root-miss", "GET", "yes", "yes", false},
			{"middle-miss", "POST", "no", "yes", false},
			{"last-miss", "POST", "yes", "no", false},
			{"both-miss", "POST", "no", "no", false},
		} {
			t.Run(mode+"/"+test.name, func(t *testing.T) {
				e := chainEngine(t, source)
				transaction := tx.New()
				transaction.Method = test.method
				transaction.Args.Add("middle", test.middle, "get")
				transaction.Args.Add("last", test.last, "get")
				transaction.MatchedVar, transaction.MatchedVal = "previous", "prior-value"
				transaction.Captures = []string{"prior-capture"}
				if mode == "evaluate" {
					e.Evaluate(transaction, 2)
				} else {
					e.Detect(transaction, 2, nil)
				}
				if test.matched {
					if transaction.Action != "deny" || transaction.Status != 406 || transaction.RuleID != "chain-root" || transaction.GetTX("root") != "1" || transaction.GetTX("middle") != "1" || transaction.GetTX("last") != "1" {
						t.Fatalf("complete chain missed: action=%s status=%d id=%s tx=%v", transaction.Action, transaction.Status, transaction.RuleID, transaction.TX)
					}
					findings := transaction.Findings()
					if len(findings) != 1 || findings[0].Score != 5 || findings[0].Variable != "REQUEST_METHOD" || findings[0].Evidence != "POST" {
						t.Fatalf("chain actions lost their own match evidence: %+v", findings)
					}
					return
				}
				if transaction.Action != "" || transaction.Status != 0 || transaction.RuleID != "" || transaction.Score != 0 || len(transaction.Findings()) != 0 || transaction.GetTX("root") != "" || transaction.GetTX("middle") != "" || transaction.GetTX("last") != "" {
					t.Fatalf("incomplete chain changed decision: action=%s status=%d id=%s score=%d tx=%v findings=%+v", transaction.Action, transaction.Status, transaction.RuleID, transaction.Score, transaction.TX, transaction.Findings())
				}
				if transaction.MatchedVar != "previous" || transaction.MatchedVal != "prior-value" || !reflect.DeepEqual(transaction.Captures, []string{"prior-capture"}) {
					t.Fatalf("failed chain leaked match metadata: %s=%q captures=%q", transaction.MatchedVar, transaction.MatchedVal, transaction.Captures)
				}
			})
		}
	}
}

func TestChainChildUsesAlternativeVariables(t *testing.T) {
	source := `SecRule REQUEST_METHOD "@streq POST" "id:chain-alternatives,phase:2,deny,chain"
SecRule ARGS:a|ARGS:b "@streq yes" "t:lowercase"`
	for _, mode := range []string{"evaluate", "detect"} {
		t.Run(mode, func(t *testing.T) {
			e := chainEngine(t, source)
			transaction := tx.New()
			transaction.Method = "POST"
			transaction.Args.Add("a", "no", "get")
			transaction.Args.Add("b", "YES", "get")
			if mode == "evaluate" {
				e.Evaluate(transaction, 2)
			} else {
				e.Detect(transaction, 2, nil)
			}
			if transaction.Action != "deny" {
				t.Fatalf("alternative child target missed: %+v", transaction.Findings())
			}
		})
	}
}

func TestChainFailedAllowDoesNotSkipFollowingRule(t *testing.T) {
	e := chainEngine(t, `SecRule REQUEST_METHOD "@streq POST" "id:partial-allow,phase:2,allow,chain"
SecRule ARGS:token "@streq allow" "nolog"
SecRule ARGS:blocked "@streq yes" "id:following-deny,phase:2,deny"`)
	transaction := tx.New()
	transaction.Method = "POST"
	transaction.Args.Add("token", "no", "get")
	transaction.Args.Add("blocked", "yes", "get")
	e.Evaluate(transaction, 2)
	if transaction.Action != "deny" || transaction.RuleID != "following-deny" || len(transaction.Findings()) != 1 {
		t.Fatalf("partial allow bypassed next rule: action=%s id=%s findings=%+v", transaction.Action, transaction.RuleID, transaction.Findings())
	}
}

func TestChainMissingChildCannotMatch(t *testing.T) {
	for _, source := range []string{
		`SecRule REQUEST_METHOD "@streq POST" "id:unfinished,phase:2,deny,chain"`,
		`SecRule REQUEST_METHOD "@streq POST" "id:unfinished,phase:2,deny,chain"
SecRule ARGS:a "@streq yes" "chain"`,
	} {
		e := New(Options{})
		e.Load(map[string]string{"incomplete.conf": source})
		if len(e.Stats().Errors) == 0 || e.Stats().Rules != 0 {
			t.Fatalf("unfinished chain was accepted: %+v", e.Stats())
		}
	}
}

func TestChainPhaseAndFilters(t *testing.T) {
	for _, mode := range []string{"evaluate", "detect", "disabled", "filtered", "wrong-phase"} {
		t.Run(mode, func(t *testing.T) {
			e := chainEngine(t, `SecRule RESPONSE_STATUS "@streq 200" "id:outbound-chain,phase:4,deny,chain"
SecRule RESPONSE_BODY "@contains secret" "t:lowercase"`)
			transaction := tx.New()
			transaction.Resp = &tx.Response{Status: 200, Body: []byte("SECRET")}
			if mode == "disabled" {
				e.SetDisabled([]string{"outbound-chain"})
			}
			switch mode {
			case "detect", "filtered":
				e.Detect(transaction, 4, func(_, _ string) bool { return mode != "filtered" })
			case "wrong-phase":
				e.Evaluate(transaction, 2)
			default:
				e.Evaluate(transaction, 4)
			}
			wantMatch := mode == "evaluate" || mode == "detect"
			if (transaction.Action == "deny") != wantMatch || (len(transaction.Findings()) > 0) != wantMatch {
				t.Fatalf("phase/filter changed: action=%s findings=%+v", transaction.Action, transaction.Findings())
			}
			for _, finding := range transaction.Findings() {
				if finding.Phase != 4 {
					t.Fatalf("child lost starter phase: %+v", finding)
				}
			}
		})
	}
}

func TestChainActionsUseTheirOwnMatch(t *testing.T) {
	e := chainEngine(t, `SecRule REQUEST_METHOD "@rx ^(POST)$" "id:context-chain,phase:2,deny,capture,setvar:tx.root_value=%{MATCHED_VAR},chain"
SecRule ARGS:token "@rx ^(yes)$" "capture,setvar:tx.child_capture=%{TX:tx.0},setvar:tx.child_value=%{MATCHED_VAR}"`)
	transaction := tx.New()
	transaction.Method = "POST"
	transaction.Args.Add("token", "yes", "get")
	e.Evaluate(transaction, 2)
	for key, want := range map[string]string{"root_value": "POST", "child_value": "yes", "child_capture": "yes", "tx.0": "POST"} {
		if got := transaction.GetTX(key); got != want {
			t.Errorf("%s=%q want %q", key, got, want)
		}
	}
	if transaction.Action != "deny" || len(transaction.Findings()) != 1 || transaction.MatchedVar != "REQUEST_METHOD" {
		t.Fatalf("chain context changed: action=%s variable=%s findings=%+v", transaction.Action, transaction.MatchedVar, transaction.Findings())
	}
}

func TestChainMalformedChildPreservesIndependentRule(t *testing.T) {
	for _, mode := range []string{"evaluate", "detect"} {
		for _, method := range []string{"GET", "POST"} {
			t.Run(mode+"/"+method, func(t *testing.T) {
				e := New(Options{InboundThreshold: 100})
				e.Load(map[string]string{"broken.conf": `SecRule REQUEST_METHOD "@streq POST" "id:bad-root,phase:2,deny,chain"
SecRule ARGS:token "@streq secret
SecRule ARGS:blocked "@streq yes" "id:following-deny,phase:2,deny"`})
				if len(e.Stats().Errors) == 0 || e.Stats().Rules != 1 {
					t.Fatalf("broken chain not isolated: %+v dump=%v", e.Stats(), e.Dump())
				}
				transaction := tx.New()
				transaction.Method = method
				transaction.Args.Add("blocked", "yes", "get")
				if mode == "evaluate" {
					e.Evaluate(transaction, 2)
				} else {
					e.Detect(transaction, 2, nil)
				}
				if transaction.Action != "deny" || transaction.RuleID != "following-deny" || len(transaction.Findings()) != 1 {
					t.Fatalf("independent rule swallowed: action=%s id=%s findings=%+v", transaction.Action, transaction.RuleID, transaction.Findings())
				}
			})
		}
	}
}

func TestChainChildStatusPreserved(t *testing.T) {
	for _, rootStatus := range []string{"", ",status:409"} {
		e := chainEngine(t, `SecRule REQUEST_METHOD "@streq POST" "id:status-root,phase:2,deny,chain`+rootStatus+`"
SecRule ARGS:token "@streq yes" "status:406"`)
		transaction := tx.New()
		transaction.Method = "POST"
		transaction.Args.Add("token", "yes", "get")
		e.Evaluate(transaction, 2)
		want := 406
		if rootStatus != "" {
			want = 409
		}
		if transaction.Action != "deny" || transaction.Status != want || len(transaction.Findings()) != 1 {
			t.Fatalf("child/root status changed: action=%s status=%d want=%d", transaction.Action, transaction.Status, want)
		}
	}
}
