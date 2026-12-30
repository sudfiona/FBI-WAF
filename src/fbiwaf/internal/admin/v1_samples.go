package admin

import (
	"net/http"
	"strings"

	"fbiwaf/internal/fusion"
)

func (s *Server) v1Samples(w http.ResponseWriter, r *http.Request, path string) {
	c := s.fusionCenter()
	if c == nil {
		v1Error(w, 503, "fusion center unavailable")
		return
	}
	if path == "/samples/export" {
		if !v1Method(w, r, "POST") {
			return
		}
		var in struct {
			Version    string `json:"version"`
			Provenance string `json:"provenance"`
			License    string `json:"license"`
			Synthetic  *bool  `json:"synthetic"`
		}
		if !v1Decode(w, r, &in) {
			return
		}
		if len(in.Version) > 128 || len(in.Provenance) > 2048 || len(in.License) > 2048 || in.Synthetic == nil {
			v1Error(w, 400, "bounded metadata and explicit synthetic flag required")
			return
		}
		d, err := c.ExportFeedback(in.Version, in.Provenance, in.License, *in.Synthetic)
		if err != nil {
			v1Error(w, 409, err.Error())
			return
		}
		v1JSON(w, 200, "ok", map[string]any{"dataset": d, "training_executed": false, "feedback": c.FeedbackStatus()})
		return
	}
	if !v1Method(w, r, "GET", "POST") {
		return
	}
	if r.Method == "GET" {
		rows := []fusion.Sample{}
		for _, row := range c.Samples() {
			if site := r.URL.Query().Get("site_id"); site == "" || row.Context.SiteID == site {
				rows = append(rows, row)
			}
		}
		v1JSON(w, 200, "ok", map[string]any{"samples": rows, "feedback": c.FeedbackStatus()})
		return
	}
	var in struct {
		Context    fusion.HTTPContext `json:"context"`
		AttackType string             `json:"attack_type"`
		Origin     string             `json:"origin"`
	}
	if !v1Decode(w, r, &in) {
		return
	}
	if siteIndex(s.rt.Config(), in.Context.SiteID) < 0 {
		v1Error(w, 404, "site not found")
		return
	}
	if strings.TrimSpace(in.AttackType) == "" || strings.TrimSpace(in.Origin) == "" || len(in.Context.RawBody) > 65536 || len(in.Context.URI) > 16384 || len(in.Context.DecodedParams) > 128 || len(in.Context.Headers) > 128 {
		v1Error(w, 400, "attack_type, origin and bounded context required")
		return
	}
	// The manual ingress is exclusively a missed-attack regression path.
	// Clients cannot turn an unverified sample into a benign training label.
	row, err := c.AddSample(in.Context, "malicious", in.AttackType, in.Origin, "test")
	if err != nil {
		v1Error(w, 409, err.Error())
		return
	}
	v1JSON(w, 200, "ok", map[string]any{"sample": row, "feedback": c.FeedbackStatus(), "training_executed": false})
}
