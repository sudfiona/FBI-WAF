package rules

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"fbiwaf/internal/tx"
)

func snapshotTransaction(t *testing.T) *tx.Transaction {
	t.Helper()
	tr := tx.New()
	if err := tr.Populate(httptest.NewRequest("GET", "http://example.test/check", nil), "test", "", nil, 1024); err != nil {
		t.Fatal(err)
	}
	tr.Resp = &tx.Response{Header: http.Header{}, Body: []byte("<?php eval($_POST['cmd']); ?>")}
	return tr
}

func TestSnapshotRulesOptionsAndDisabledRemainPinned(t *testing.T) {
	e := New(Options{InboundThreshold: 100, OutboundThreshold: 100, Semantic: true})
	e.Load(map[string]string{"old.conf": "SecAction \"id:old,phase:1,noscore,setvar:tx.version=old\"\nSecRule TX:version \"@streq old\" \"id:old-response,phase:4,deny,status:451\""})
	e.SetDisabled([]string{"old-response"})
	s := e.Snapshot()
	tr := snapshotTransaction(t)
	s.Evaluate(tr, 1)
	c, err := Compile(map[string]string{"new.conf": `SecAction "id:new,phase:4,noscore,setvar:tx.version=new"`})
	if err != nil {
		t.Fatal(err)
	}
	e.Replace(c)
	e.SetDisabled(nil)
	e.SetOptions(Options{InboundThreshold: 1, OutboundThreshold: 1})
	s.Evaluate(tr, 4)
	if tr.GetTX("version") != "old" || tr.Action != "" || len(tr.Findings()) != 1 {
		t.Fatalf("pinned rules/disabled changed: %+v", tr)
	}
	s.EvaluateResponseSemantic(tr)
	if len(tr.Findings()) <= 1 {
		t.Fatal("pinned semantic option was lost")
	}
	fresh := snapshotTransaction(t)
	e.Snapshot().Evaluate(fresh, 4)
	e.Snapshot().EvaluateResponseSemantic(fresh)
	if fresh.GetTX("version") != "new" || len(fresh.Findings()) != 1 {
		t.Fatalf("new request did not use current state: %+v", fresh)
	}
}

func TestSnapshotConcurrentPublicationAcrossPhases(t *testing.T) {
	e := New(Options{InboundThreshold: 100, OutboundThreshold: 100})
	variants := make([]*Compiled, 2)
	for i := range variants {
		text := fmt.Sprintf("SecAction \"id:init%d,phase:1,noscore,setvar:tx.version=%d\"\nSecRule TX:version \"@streq %d\" \"id:mixed%d,phase:2,deny,status:451\"", i, i, 1-i, i)
		var err error
		variants[i], err = Compile(map[string]string{"version.conf": text})
		if err != nil {
			t.Fatal(err)
		}
	}
	e.Replace(variants[0])
	var wg sync.WaitGroup
	for worker := 0; worker < 5; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				if worker == 0 {
					e.Replace(variants[i%2])
					continue
				}
				s := e.Snapshot()
				tr := snapshotTransaction(t)
				s.Detect(tr, 1, nil)
				s.Detect(tr, 2, nil)
				if tr.Action != "" || len(tr.Findings()) != 1 {
					t.Errorf("mixed snapshot: action=%q findings=%v", tr.Action, tr.Findings())
					return
				}
			}
		}(worker)
	}
	wg.Wait()
}

func TestSnapshotThresholdAndDisabledChangesApplyOnlyToFreshViews(t *testing.T) {
	for _, detect := range []bool{false, true} {
		t.Run(fmt.Sprintf("detect=%t", detect), func(t *testing.T) {
			e := New(Options{InboundThreshold: 100})
			e.Load(map[string]string{"score.conf": `SecAction "id:score,phase:2,severity:'CRITICAL'"`})
			s := e.Snapshot()
			e.SetOptions(Options{InboundThreshold: 1})
			tr := snapshotTransaction(t)
			if detect {
				s.Detect(tr, 2, nil)
			} else {
				s.Evaluate(tr, 2)
			}
			if tr.Score != 5 || tr.Action == "deny" {
				t.Fatalf("pinned threshold changed: score=%d action=%q", tr.Score, tr.Action)
			}
			fresh := snapshotTransaction(t)
			e.Snapshot().Evaluate(fresh, 2)
			if fresh.Action != "deny" {
				t.Fatal("fresh threshold not applied")
			}
			e.SetDisabled([]string{"score"})
			stillOld := snapshotTransaction(t)
			s.Detect(stillOld, 2, nil)
			if stillOld.Score != 5 {
				t.Fatal("disabled map mutated old snapshot")
			}
			fresh = snapshotTransaction(t)
			e.Snapshot().Detect(fresh, 2, nil)
			if len(fresh.Findings()) != 0 {
				t.Fatal("fresh disabled IDs not applied")
			}
		})
	}
}

func TestSnapshotDetectSurvivesPublicationFromInclude(t *testing.T) {
	e := New(Options{})
	e.Load(map[string]string{"old.conf": "SecAction \"id:old-init,phase:1,noscore,setvar:tx.version=old\"\nSecRule TX:version \"@streq old\" \"id:old-check,phase:2,deny,status:451\""})
	s := e.Snapshot()
	tr := snapshotTransaction(t)
	published := false
	include := func(file, tags string) bool {
		if !published {
			published = true
			e.Load(map[string]string{"new.conf": `SecAction "id:new,phase:2,noscore,setvar:tx.version=new"`})
			e.SetDisabled([]string{"old-check"})
			e.SetOptions(Options{Paranoia: 4})
		}
		return true
	}
	s.Detect(tr, 1, include)
	s.Detect(tr, 2, include)
	if !published || tr.GetTX("version") != "old" || tr.RuleID != "old-check" || tr.Status != 451 || len(tr.Findings()) != 2 {
		t.Fatalf("callback publication changed in-flight detection: %+v", tr)
	}
	fresh := snapshotTransaction(t)
	e.Snapshot().Detect(fresh, 2, nil)
	if fresh.GetTX("version") != "new" || fresh.RuleID != "new" || len(fresh.Findings()) != 1 {
		t.Fatalf("fresh detector missed publication: %+v", fresh)
	}
}
