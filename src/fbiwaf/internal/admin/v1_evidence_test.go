package admin

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"fbiwaf/internal/evidence"
)

type evidenceTestRuntime struct {
	*v1TestRuntime
	journal *evidence.Store
}

func (r *evidenceTestRuntime) EvidenceJournal() *evidence.Store { return r.journal }

func TestEvidenceQueryRequiresAuthAndVerifiesJournal(t *testing.T) {
	_, base := newV1Test(t)
	path := filepath.Join(t.TempDir(), "journal.jsonl")
	store, err := evidence.Open(path, evidence.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	_, err = store.Append(evidence.Record{TraceID: "trace-test", SiteID: "demo", PolicyVersion: "1", EventType: "final_verdict", FinalAction: "OBSERVE", Status: "PARTIAL"})
	if err != nil {
		t.Fatal(err)
	}
	rt := &evidenceTestRuntime{base, store}
	s := New(rt, base.cfg, filepath.Join(t.TempDir(), "config.json"))
	defer s.Close()
	token := base.cfg.Admin.APIToken
	assertEnvelope(t, requestV1(s, "GET", "/api/v1/evidence/trace-test", "", "", nil), 401)
	w := requestV1(s, "GET", "/api/v1/evidence/trace-test", "", token, nil)
	assertEnvelope(t, w, 200)
	if !strings.Contains(w.Body.String(), `"chain_verified":true`) || !strings.Contains(w.Body.String(), `"complete_trace_supported":false`) {
		t.Fatalf("misleading envelope: %s", w.Body.String())
	}
	assertEnvelope(t, requestV1(s, "GET", "/api/v1/evidence/missing", "", token, nil), 404)
	assertEnvelope(t, requestV1(s, "POST", "/api/v1/evidence/trace-test", "{}", token, nil), 405)
	// Truncation after an acknowledged record must not return a clean trace.
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	assertEnvelope(t, requestV1(s, "GET", "/api/v1/evidence/trace-test", "", token, nil), 503)
}
