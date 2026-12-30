package admin

import (
	"errors"
	"net/http"

	"fbiwaf/internal/evidence"
)

// v1Evidence exposes metadata through existing management authentication.
// This single-role deployment does not claim tenant isolation.
func (s *Server) v1Evidence(w http.ResponseWriter, r *http.Request, trace string) {
	if !v1Method(w, r, http.MethodGet) {
		return
	}
	valid := trace != "" && len(trace) <= 128
	for _, c := range trace {
		if c < 33 || c == 127 || c == '/' || c == 92 {
			valid = false
		}
	}
	if !valid {
		v1Error(w, 400, "invalid trace identifier")
		return
	}
	rt, ok := s.rt.(interface{ EvidenceJournal() *evidence.Store })
	if !ok || rt.EvidenceJournal() == nil {
		v1Error(w, 503, "evidence journal unavailable")
		return
	}
	store := rt.EvidenceJournal()
	entries, err := store.Lookup(trace)
	if errors.Is(err, evidence.ErrBusy) {
		w.Header().Set("Retry-After", "1")
		v1Error(w, 429, "evidence verification busy")
		return
	}
	if errors.Is(err, evidence.ErrQueryLimit) {
		v1Error(w, 413, "trace exceeds evidence query limit")
		return
	}
	if errors.Is(err, evidence.ErrNotFound) {
		v1Error(w, 404, "trace not found")
		return
	}
	if err != nil {
		v1Error(w, 503, "evidence lookup unavailable")
		return
	}
	v1JSON(w, 200, "ok", map[string]any{"trace_id": trace, "scope": "local_decision_metadata", "verification_scope": "fsync_acknowledged_snapshot_prefix", "chain_verified": true, "evidence_status": "PARTIAL", "complete_trace_supported": false, "entries": entries})
}
