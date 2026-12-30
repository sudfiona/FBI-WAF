package site

import (
	"fbiwaf/internal/fusion"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

type failedDecisionWriter struct{ header http.Header }

func (w *failedDecisionWriter) Header() http.Header       { return w.header }
func (w *failedDecisionWriter) WriteHeader(int)           {}
func (w *failedDecisionWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestDecisionExecutionRecordsWriteFailure(t *testing.T) {
	for _, block := range []bool{false, true} {
		p := fusion.PlanPolicy()
		p.ObserveOnly = !block
		p.AutoBanTTLSec = 0
		rt, _, _ := gatewayFixture(t, &p, "block", "reverse_proxy", []byte("ok"))
		req := httptest.NewRequest("GET", "http://test.local/?test=bad", nil)
		req.RemoteAddr = "192.0.2.1:12345"
		w := &failedDecisionWriter{http.Header{}}
		rt.ServeHTTP(w, req)
		entries, err := rt.EvidenceJournal().Lookup(w.Header().Get("X-Trace-ID"))
		if err != nil || len(entries) != 2 || entries[1].Record.ExecutionResult != "WRITE_FAILED" {
			t.Fatalf("block=%v entries=%+v err=%v", block, entries, err)
		}
	}
}
