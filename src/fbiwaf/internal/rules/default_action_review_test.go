package rules

import (
	"fmt"
	"strings"
	"sync"
	"testing"

	"fbiwaf/internal/tx"
)

func TestReviewDefaultActionInvalidBlockBeforeExpansion(t *testing.T) {
	for _, directive := range []string{`SecAction "phase:2,block:bad"`, `SecRule ARGS:q "@unconditionalMatch" "phase:2,block:bad"`} {
		body := "SecDefaultAction \"phase:2,pass\"\n" + directive
		if c, err := Compile(map[string]string{"invalid-block.conf": body}); c != nil || err == nil || !strings.Contains(err.Error(), "invalid status action") {
			t.Fatalf("invalid source block was hidden: candidate=%v err=%v", c, err)
		}
	}
}

func TestReviewDefaultActionBlockExplicitStatusPrecedence(t *testing.T) {
	for _, defaults := range []string{"deny:451", "drop:status:451"} {
		for _, actions := range []string{"status:409,block", "block,status:409"} {
			t.Run(defaults+"/"+actions, func(t *testing.T) {
				body := fmt.Sprintf("SecDefaultAction \"phase:2,%s\"\nSecAction \"id:status,noscore,%s\"", defaults, actions)
				c, err := Compile(map[string]string{"status.conf": body})
				if err != nil {
					t.Fatal(err)
				}
				for _, detect := range []bool{false, true} {
					e := New(Options{InboundThreshold: 100})
					e.Replace(c)
					tr := tx.New()
					if detect {
						e.Detect(tr, 2, nil)
					} else {
						e.Evaluate(tr, 2)
					}
					if tr.Status != 409 {
						t.Fatalf("detect=%v explicit status replaced by inherited inline status: got %d", detect, tr.Status)
					}
				}
			})
		}
	}
}

func TestReviewDefaultActionChainDefaultIsolation(t *testing.T) {
	body := `SecDefaultAction "phase:1,allow,status:451,log,auditlog,t:lowercase"
SecDefaultAction "phase:4,deny,status:499,t:uppercase"
SecRule ARGS:a "@streq root" "id:root,phase:1,pass,noscore,chain"
SecRule ARGS:b "@streq child" "phase:4"`
	c, err := Compile(map[string]string{"chain-isolation.conf": body})
	if err != nil {
		t.Fatal(err)
	}
	child := c.rules[0].Chain[0]
	if child.Phase != 1 || child.TKey != "lowercase" {
		t.Fatalf("child selected wrong defaults: phase=%d transforms=%s", child.Phase, child.TKey)
	}
	for _, action := range child.Actions {
		if action.Name != "t" && action.Name != "phase" {
			t.Fatalf("child inherited parent control: %+v", child.Actions)
		}
	}
	e := New(Options{InboundThreshold: 100})
	e.Replace(c)
	tr := tx.New()
	tr.Args.Add("a", "ROOT", "get")
	tr.Args.Add("b", "CHILD", "get")
	e.Evaluate(tr, 1)
	if tr.Action != "" || tr.Status != 451 || len(tr.Findings()) != 1 {
		t.Fatalf("child default controls changed starter: action=%s status=%d findings=%v", tr.Action, tr.Status, tr.Findings())
	}
}

func TestReviewDefaultActionConcurrentDifferentContexts(t *testing.T) {
	var wg sync.WaitGroup
	for worker := 0; worker < 12; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			status := 410 + worker
			transform, token := "lowercase", "hit"
			if worker%2 != 0 {
				transform, token = "uppercase", "HIT"
			}
			body := fmt.Sprintf("SecDefaultAction \"phase:2,deny,status:%d,t:%s\"\nSecRule ARGS:q \"@streq %s\" \"id:own,noscore\"", status, transform, token)
			for i := 0; i < 25; i++ {
				c, err := Compile(map[string]string{"own.conf": body, "sibling.conf": `SecAction "id:sibling,phase:3,pass,noscore"`})
				if err != nil {
					t.Error(err)
					return
				}
				if c.rules[0].TKey != transform || c.rules[1].TKey != "" || c.rules[1].HasAction("deny") {
					t.Errorf("defaults leaked between contexts: own=%+v sibling=%+v", c.rules[0], c.rules[1])
					return
				}
				e := New(Options{InboundThreshold: 100})
				e.Replace(c)
				tr := tx.New()
				tr.Args.Add("q", "HiT", "get")
				e.Evaluate(tr, 2)
				if tr.Action != "deny" || tr.Status != status {
					t.Errorf("defaults leaked between concurrent parses: worker=%d action=%s status=%d", worker, tr.Action, tr.Status)
					return
				}
			}
		}(worker)
	}
	wg.Wait()
}
