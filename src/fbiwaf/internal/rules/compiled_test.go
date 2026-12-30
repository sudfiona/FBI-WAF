package rules

import (
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"

	"fbiwaf/internal/tx"
)

func TestCompiledCandidateFailureAndPublication(t *testing.T) {
	e := New(Options{})
	e.Load(map[string]string{"old.conf": `SecRule REQUEST_URI "@streq /old" "id:old,phase:1,deny,status:451"`})
	e.SetDisabled([]string{"future"})
	before, items := e.Stats(), e.Items("", "", 0)
	c, err := Compile(map[string]string{
		"valid.conf": `SecRule REQUEST_URI "@streq /new" "id:new,phase:1,deny,status:429"`,
		"bad.conf":   `SecRule REQUEST_URI "@rx [" "id:bad,phase:1,deny"`,
	})
	if err == nil || c != nil || !strings.Contains(err.Error(), "bad.conf:1") {
		t.Fatalf("bad candidate accepted: %v %v", c, err)
	}
	e.Replace(c)
	if !reflect.DeepEqual(e.Stats(), before) || !reflect.DeepEqual(e.Items("", "", 0), items) {
		t.Fatal("compilation failure changed active snapshot")
	}
	c, err = Compile(map[string]string{"new.conf": `SecRule REQUEST_URI "@streq /new" "id:new,phase:1,deny,status:429"`})
	if err != nil {
		t.Fatal(err)
	}
	e.Replace(c)
	if got := e.Items("", "", 0); len(got) != 1 || got[0].ID != "new" || !reflect.DeepEqual(e.DisabledIDs(), []string{"future"}) {
		t.Fatalf("wrong publication: %+v", got)
	}
}

func TestCompiledConcurrentReplaceAndEvaluate(t *testing.T) {
	build := func(id string) *Compiled {
		c, err := Compile(map[string]string{id + ".conf": `SecRule REQUEST_URI "@streq /probe" "id:` + id + `,phase:1,deny,status:451"`})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	a, b := build("a"), build("b")
	e := New(Options{})
	e.Replace(a)
	var wg sync.WaitGroup
	for worker := 0; worker < 6; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				if worker < 2 {
					e.Replace([]*Compiled{a, b}[i%2])
					continue
				}
				tr := tx.New()
				if err := tr.Populate(httptest.NewRequest("GET", "http://example.test/probe", nil), "test", "", nil, 1024); err != nil {
					t.Error(err)
					return
				}
				e.Evaluate(tr, 1)
				if (tr.RuleID != "a" && tr.RuleID != "b") || tr.Status != 451 || len(tr.Findings()) != 1 {
					t.Errorf("partial candidate: id=%q status=%d findings=%v", tr.RuleID, tr.Status, tr.Findings())
					return
				}
			}
		}(worker)
	}
	wg.Wait()
}
