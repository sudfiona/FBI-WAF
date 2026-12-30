package site

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"fbiwaf/internal/config"
	"fbiwaf/internal/evidence"
	"fbiwaf/internal/fusion"
)

func TestDecisionJournalTracePersistsWithoutPayload(t *testing.T) {
	p := fusion.PlanPolicy()
	p.AutoBanTTLSec = 0
	rt, calls, _ := gatewayFixture(t, &p, "block", "reverse_proxy", []byte("ok"))
	w := gatewayRequest(rt, "/?test=bad&password=private-secret-value")
	if w.Code != 200 || *calls != 1 {
		t.Fatalf("status=%d calls=%d", w.Code, *calls)
	}
	trace := w.Header().Get("X-Trace-ID")
	entries, err := rt.EvidenceJournal().Lookup(trace)
	if err != nil || len(entries) != 2 {
		t.Fatalf("entries=%+v err=%v", entries, err)
	}
	if entries[0].Record.FinalAction != "OBSERVE" || entries[0].Record.EventType != "final_verdict" || entries[1].Record.ExecutionResult != "RESPONSE_ATTEMPTED" || entries[1].PrevHash != entries[0].Hash {
		t.Fatalf("records=%+v", entries)
	}
	if len(entries[0].Record.ModuleResults) == 0 || entries[0].Record.ModuleResults[0].InputHash == "" {
		t.Fatal("missing module input hash")
	}
	ev := rt.Log().Recent(1)
	if ev[0].Action != "observe" || ev[0].FinalVerdict != "OBSERVE" || ev[0].EvidenceStatus != "PARTIAL" {
		t.Fatalf("audit=%+v", ev)
	}
	path := rt.Config().Evidence.Path
	rt.Close()
	raw, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(raw), "private-secret-value") || strings.Contains(string(raw), "test=bad") {
		t.Fatalf("raw privacy err=%v", err)
	}
	store, err := evidence.Open(path, evidence.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	got, err := store.Lookup(trace)
	if err != nil || len(got) != 2 || got[1].Hash != entries[1].Hash {
		t.Fatalf("restart mismatch: %+v %v", got, err)
	}
}

func TestEvidenceFailureModesRemainExplicit(t *testing.T) {
	for _, mode := range []string{"limit", "preserve_business"} {
		t.Run(mode, func(t *testing.T) {
			p := fusion.PlanPolicy()
			rt, calls, _ := gatewayFixture(t, &p, "block", "reverse_proxy", []byte("ok"))
			cfg := rt.Config()
			cfg.Evidence.FailureMode = mode
			if err := rt.EvidenceJournal().Close(); err != nil {
				t.Fatal(err)
			}
			w := gatewayRequest(rt, "/")
			want, wantCalls := 503, 0
			if mode == "preserve_business" {
				want, wantCalls = 200, 1
			}
			if w.Code != want || *calls != wantCalls {
				t.Fatalf("status=%d calls=%d", w.Code, *calls)
			}
			ev := rt.Log().Recent(1)
			if len(ev) != 1 || ev[0].EvidenceStatus != "UNAVAILABLE" || rt.DecisionEvidenceHealth()["healthy"] != false {
				t.Fatalf("health/audit %+v", ev)
			}
		})
	}
}

func TestEvidenceConfigurationReloadIsStartupOnly(t *testing.T) {
	p := fusion.PlanPolicy()
	rt, _, _ := gatewayFixture(t, &p, "block", "reverse_proxy", []byte("ok"))
	old := rt.Config()
	copy := *old
	copy.Evidence.Path = filepath.Join(t.TempDir(), "other.jsonl")
	if err := rt.ReloadChecked(&copy); err == nil {
		t.Fatal("evidence path silently changed")
	}
	if rt.Config().Evidence.Path != old.Evidence.Path {
		t.Fatal("failed reload replaced evidence config")
	}
}

func TestRemoteNormalizedProfileCannotClearFallback(t *testing.T) {
	p := fusion.PlanPolicy()
	rt, _, _ := gatewayFixture(t, &p, "block", "reverse_proxy", []byte("ok"))
	rt.Config().PolicySync.Enabled = true
	next := *rt.Config()
	next.Sites = append([]config.Site(nil), rt.Config().Sites...)
	next.Sites[0].Fusion = nil
	if err := rt.ReloadChecked(&next); err == nil {
		t.Fatal("remote normalized fallback silently cleared")
	}
}
