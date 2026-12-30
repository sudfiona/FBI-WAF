package site

import (
	"context"
	"net/http"

	"fbiwaf/internal/rules"
)

type ruleSnapshotKey struct{}

func (r *Runtime) pinRules(req *http.Request) *http.Request {
	return req.WithContext(context.WithValue(req.Context(), ruleSnapshotKey{}, r.engine.Snapshot()))
}

func (r *Runtime) requestRules(req *http.Request) *rules.Snapshot {
	if snapshot, ok := req.Context().Value(ruleSnapshotKey{}).(*rules.Snapshot); ok {
		return snapshot
	}
	// Internal callers that bypass ServeHTTP still get one coherent detector view.
	return r.engine.Snapshot()
}
