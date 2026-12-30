package rules

import (
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"

	"fbiwaf/internal/tx"
)

func TestDefaultActionOrderAndFileScope(t *testing.T) {
	files := map[string]string{
		"a.conf": `SecRule ARGS:q "@streq before" "id:before"
SecDefaultAction "phase:2,deny,status:451,log,t:lowercase"
SecRule ARGS:q "@streq inherited" "id:inherited"
SecAction "id:init,pass,noscore,setvar:tx.ready=1"
SecDefaultAction [phase:3,pass,nolog,t:uppercase]
SecRule ARGS:q "@streq LATER" "id:later,phase:3"`,
		"b.conf": `SecRule ARGS:q "@streq OTHER" "id:other"`,
	}
	candidate, err := Compile(files)
	if err != nil {
		t.Fatal(err)
	}
	if len(candidate.rules) != 5 {
		t.Fatalf("defaults counted as rules: %d", len(candidate.rules))
	}
	for i, want := range []struct {
		phase      int
		transforms string
	}{{2, ""}, {2, "lowercase"}, {2, "lowercase"}, {3, "uppercase"}, {2, ""}} {
		r := candidate.rules[i]
		if r.Phase != want.phase || r.TKey != want.transforms {
			t.Errorf("rule %d: phase=%d transforms=%q", i, r.Phase, r.TKey)
		}
	}
	for _, detect := range []bool{false, true} {
		e := New(Options{InboundThreshold: 100})
		e.Replace(candidate)
		tr := tx.New()
		tr.Args.Add("q", "INHERITED", "get")
		if detect {
			e.Detect(tr, 2, nil)
		} else {
			e.Evaluate(tr, 2)
		}
		wantID, wantFindings := "inherited", 1
		if detect {
			wantID, wantFindings = "init", 2 // Detect collects every matching root.
		}
		if tr.Action != "deny" || tr.Status != 451 || tr.RuleID != wantID || len(tr.Findings()) != wantFindings {
			t.Fatalf("detect=%v: action=%s status=%d id=%s findings=%v", detect, tr.Action, tr.Status, tr.RuleID, tr.Findings())
		}
	}
}

func TestDefaultActionExplicitOverrides(t *testing.T) {
	for _, tc := range []struct {
		actions, transforms string
		phase, status       int
		decision            string
	}{
		{"", "lowercase", 2, 451, "deny"},
		{",pass,nolog,noauditlog", "lowercase", 2, 451, ""},
		{",phase:1,pass", "", 1, 0, ""},
		{",drop,status:429", "lowercase", 2, 429, "drop"},
		{",deny:status:409", "lowercase", 2, 409, "deny"},
		{",t:uppercase", "lowercase,uppercase", 2, 451, "deny"},
		{",t:none,t:uppercase", "uppercase", 2, 451, "deny"},
	} {
		t.Run(tc.actions, func(t *testing.T) {
			c, err := Compile(map[string]string{"defaults.conf": `SecDefaultAction "phase:2,deny,status:451,log,auditlog,t:lowercase"` + "\n" + `SecRule ARGS:q "@unconditionalMatch" "id:explicit,noscore` + tc.actions + `"`})
			if err != nil {
				t.Fatal(err)
			}
			r := c.rules[0]
			if r.Phase != tc.phase || r.TKey != tc.transforms {
				t.Fatalf("phase=%d transforms=%s", r.Phase, r.TKey)
			}
			if strings.Contains(tc.actions, "nolog") && (r.HasAction("log") || r.HasAction("auditlog")) {
				t.Fatal("explicit log markers did not replace defaults")
			}
			for _, detect := range []bool{false, true} {
				e := New(Options{InboundThreshold: 100})
				e.Replace(c)
				tr := tx.New()
				tr.Args.Add("q", "MiXeD", "get")
				if detect {
					e.Detect(tr, tc.phase, nil)
				} else {
					e.Evaluate(tr, tc.phase)
				}
				if tr.Action != tc.decision || tr.Status != tc.status || len(tr.Findings()) != 1 {
					t.Fatalf("detect=%v action=%s status=%d findings=%v", detect, tr.Action, tr.Status, tr.Findings())
				}
			}
		})
	}
}

func TestDefaultActionChain(t *testing.T) {
	for _, rootActions := range []string{"", ",pass"} {
		c, err := Compile(map[string]string{"chain.conf": `SecDefaultAction "phase:1,deny,status:451,t:lowercase"` + "\n" + `SecRule ARGS:a "@streq root" "id:root,phase:1,noscore,chain` + rootActions + `"` + "\n" + `SecRule ARGS:b "@streq CHILD" "phase:4,t:none,t:uppercase,setvar:tx.child=1"`})
		if err != nil {
			t.Fatal(err)
		}
		r := c.rules[0]
		if len(r.Chain) != 1 || r.Chain[0].Phase != 1 || r.TKey != "lowercase" || r.Chain[0].TKey != "uppercase" || r.Chain[0].HasAction("deny") {
			t.Fatalf("bad chain: %+v", r)
		}
		for _, detect := range []bool{false, true} {
			for _, match := range []bool{false, true} {
				e := New(Options{InboundThreshold: 100})
				e.Replace(c)
				tr := tx.New()
				tr.Args.Add("a", "ROOT", "get")
				value := "miss"
				if match {
					value = "child"
				}
				tr.Args.Add("b", value, "get")
				if detect {
					e.Detect(tr, 1, nil)
				} else {
					e.Evaluate(tr, 1)
				}
				wantAction := ""
				if match && rootActions == "" {
					wantAction = "deny"
				}
				wantFindings := 0
				if match {
					wantFindings = 1
				}
				if tr.Action != wantAction || len(tr.Findings()) != wantFindings || (tr.GetTX("child") == "1") != match {
					t.Fatalf("detect=%v match=%v root=%q: action=%s tx=%v findings=%v", detect, match, rootActions, tr.Action, tr.TX, tr.Findings())
				}
			}
		}
	}
}

func TestDefaultActionBadDeclarationPreservesEngine(t *testing.T) {
	for _, declaration := range []string{
		``, `""`, `"deny"`, `"phase:1"`, `"phase:0,deny"`, `"phase:5,deny"`, `"phase:x,deny"`,
		`"phase:1,deny,status:200"`, `"phase:1,deny:bad"`, `"phase:1,deny,t:unknown"`, `"phase:1,deny,t:none"`, `"phase:1,block"`, `"phase:1,redirect:/next"`,
		`"phase:1,deny,id:bad"`, `"phase:1,deny,setvar:tx.leak=1"`, `"phase:1,deny,ctl:ruleEngine=Off"`, `"phase:1,deny,chain"`,
		`"phase:1,deny,msg:bad"`, `"phase:1,deny,unknown"`, `"phase:1,deny,pass"`, `"phase:1,phase:2,deny"`, `"phase:1,deny,log,nolog"`,
		`"phase:1,deny,,log"`, `"phase:1,deny,"`, `",phase:1,deny"`, `"phase:1,pass:bad"`, `"phase:1,deny" trailing`, `"phase:1,deny"suffix`, `"phase:1,deny`,
		`[phase:1,deny,t:'lowercase]`,
	} {
		t.Run(declaration, func(t *testing.T) {
			e := New(Options{})
			e.Load(map[string]string{"old.conf": `SecRule ARGS:q "@streq hit" "id:old,phase:1,deny,status:409"`})
			before := e.Stats()
			items := e.Items("", "", 0)
			body := "# source\nSecAction \"id:leak,setvar:tx.leak=1\"\nSecDefaultAction " + declaration
			rows, errs := ParseFile("bad.conf", body)
			if len(rows) != 0 || len(errs) != 1 || !strings.Contains(errs[0].Error(), "bad.conf:3: invalid SecDefaultAction") {
				t.Fatalf("rows=%v errs=%v", rows, errs)
			}
			c, err := Compile(map[string]string{"bad.conf": body})
			if c != nil || err == nil {
				t.Fatalf("candidate accepted: %v %v", c, err)
			}
			e.Replace(c)
			if !reflect.DeepEqual(before, e.Stats()) || !reflect.DeepEqual(items, e.Items("", "", 0)) {
				t.Fatal("bad candidate changed active engine")
			}
			tr := tx.New()
			tr.Args.Add("q", "hit", "get")
			e.Evaluate(tr, 1)
			if tr.Action != "deny" || tr.Status != 409 || tr.RuleID != "old" || tr.GetTX("leak") != "" {
				t.Fatalf("old engine lost: %+v", tr)
			}
		})
	}
}

func TestDefaultActionContinuationsPreflightAndChainBoundary(t *testing.T) {
	rows, errs := ParseFile("mixed.conf", "\ufeff# source\n sEcDeFaUlTaCtIoN\t\\\n[phase:1,deny,t:lowercase]\nSecRule ARGS:q \"@streq hit\" \"id:hit\"")
	if len(errs) != 0 || len(rows) != 1 || rows[0].Line != 4 || rows[0].Phase != 2 || len(rows[0].T) != 0 {
		t.Fatalf("rows=%v errs=%v", rows, errs)
	}
	_, errs = ParseFile("preflight.conf", `SecRule ARGS:q "@pmFromFile missing.txt" "id:io"`+"\nSecDefaultAction \"phase:0,deny\"")
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), "preflight.conf:2: invalid SecDefaultAction") {
		t.Fatalf("preflight: %v", errs)
	}
	rows, errs = ParseFile("chain.conf", `SecRule ARGS:q "@streq hit" "id:root,chain"`+"\nSecDefaultAction \"phase:1,deny\"\n"+`SecRule ARGS:q "@streq hit" "pass"`)
	if len(rows) != 0 || len(errs) != 1 || !strings.Contains(errs[0].Error(), "chain.conf:2: SecDefaultAction cannot interrupt") {
		t.Fatalf("chain boundary: %v %v", rows, errs)
	}
}

func TestDefaultActionPhaseSelectionAndBlock(t *testing.T) {
	for _, decision := range []string{"pass", "deny", "drop", "allow"} {
		t.Run(decision, func(t *testing.T) {
			body := `SecDefaultAction "phase:1,` + decision + `,t:lowercase"` + "\n" +
				`SecDefaultAction "phase:2,deny,status:451,t:uppercase"` + "\n" +
				`SecRule ARGS:q "@streq hit" "id:one,phase:1,block,noscore"` + "\n" +
				`SecRule ARGS:q "@streq HIT" "id:two,noscore"`
			c, err := Compile(map[string]string{"phase.conf": body})
			if err != nil {
				t.Fatal(err)
			}
			if c.rules[0].TKey != "lowercase" || c.rules[1].TKey != "uppercase" || c.rules[0].HasAction("block") || !c.rules[0].HasAction(decision) {
				t.Fatalf("wrong phase defaults: %+v %+v", c.rules[0], c.rules[1])
			}
			for _, phase := range []int{1, 2} {
				e := New(Options{InboundThreshold: 100})
				e.Replace(c)
				tr := tx.New()
				tr.Args.Add("q", "HiT", "get")
				e.Evaluate(tr, phase)
				want := decision
				if phase == 2 {
					want = "deny"
				}
				if want == "pass" {
					want = ""
				}
				if tr.Action != want || len(tr.Findings()) != 1 {
					t.Fatalf("phase=%d action=%s want=%s findings=%v", phase, tr.Action, want, tr.Findings())
				}
			}
		})
	}
	rows, errs := ParseFile("duplicate.conf", `SecDefaultAction "phase:2,deny"`+"\n"+`SecDefaultAction "phase:+02,pass"`)
	if len(rows) != 0 || len(errs) != 1 || !strings.Contains(errs[0].Error(), "duplicate.conf:2: invalid SecDefaultAction: duplicate defaults for phase 2") {
		t.Fatalf("duplicate phase: rows=%v errs=%v", rows, errs)
	}
}

func TestDefaultActionConcurrentParseAndReplace(t *testing.T) {
	e := New(Options{InboundThreshold: 100})
	var wg sync.WaitGroup
	for worker := 0; worker < 4; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 30; i++ {
				id := fmt.Sprintf("w%d", worker)
				c, err := Compile(map[string]string{"default.conf": `SecDefaultAction "phase:1,deny,status:451,t:lowercase"` + "\n" + `SecRule ARGS:q "@streq hit" "id:` + id + `,phase:1"`})
				if err != nil {
					t.Error(err)
					return
				}
				e.Replace(c)
				tr := tx.New()
				tr.Args.Add("q", "HIT", "get")
				e.Evaluate(tr, 1)
				if tr.Action != "deny" || tr.Status != 451 || len(tr.Findings()) != 1 {
					t.Errorf("partial defaults: action=%s status=%d findings=%v", tr.Action, tr.Status, tr.Findings())
					return
				}
			}
		}(worker)
	}
	wg.Wait()
}
