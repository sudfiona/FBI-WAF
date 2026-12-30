package admin

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strconv"

	"fbiwaf/internal/site"
)

type tamperAdminRuntime interface {
	TamperBaselineSnapshot(string, int) (site.TamperBaselineStatus, bool)
	ApproveTamperBaseline(string, string, []byte) error
}

func (s *Server) v1TamperBaselines(w http.ResponseWriter, r *http.Request, id string) {
	if !v1Method(w, r, "GET", "POST") {
		return
	}
	rt, ok := s.rt.(tamperAdminRuntime)
	if !ok {
		v1Error(w, 503, "tamper runtime unavailable")
		return
	}
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 || v > 1000 {
			v1Error(w, 400, "limit must be between 1 and 1000")
			return
		}
		limit = v
	}
	status, found := rt.TamperBaselineSnapshot(id, limit)
	if !found {
		v1Error(w, 404, "site not found")
		return
	}
	if r.Method == "GET" {
		if status.Enabled && !status.Available {
			v1Error(w, 503, "tamper baseline unavailable")
			return
		}
		v1JSON(w, 200, "ok", status)
		return
	}
	if !status.Enabled {
		v1Error(w, 409, "tamper protection disabled")
		return
	}
	if !status.Available {
		v1Error(w, 503, "tamper baseline unavailable")
		return
	}
	var in struct {
		Path    string  `json:"path"`
		Content *string `json:"content"`
	}
	if !v1Decode(w, r, &in) {
		return
	}
	if !site.ValidTamperBaselinePath(in.Path) || in.Content == nil {
		v1Error(w, 400, "valid path and explicit content are required")
		return
	}
	body := []byte(*in.Content)
	if err := rt.ApproveTamperBaseline(id, in.Path, body); err != nil {
		switch {
		case site.IsTamperSiteMissing(err):
			v1Error(w, 404, "site not found")
		case site.IsTamperUnavailable(err):
			v1Error(w, 503, "tamper baseline unavailable")
		case site.IsTamperDisabled(err):
			v1Error(w, 409, "tamper protection disabled or unavailable")
		default:
			v1Error(w, 500, "baseline approval failed")
		}
		return
	}
	sum := sha256.Sum256(body)
	v1JSON(w, 200, "approved", map[string]any{"site_id": id, "path": in.Path, "sha256": hex.EncodeToString(sum[:]), "saved": true})
}
