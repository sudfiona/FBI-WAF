package site

import "sort"

// TamperBaselineRow contains metadata only; baseline content is never retained.
type TamperBaselineRow struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type TamperBaselineStatus struct {
	SiteID    string              `json:"site_id"`
	Enabled   bool                `json:"enabled"`
	Available bool                `json:"available"`
	Total     int                 `json:"total"`
	Truncated bool                `json:"truncated"`
	Items     []TamperBaselineRow `json:"items"`
	PathGlobs []string            `json:"path_globs"`
	ScopeMode string              `json:"scope_mode"`
}

// ValidTamperBaselinePath uses exactly the same keys accepted by Approve.
func ValidTamperBaselinePath(path string) bool { return validTamperPath(path) }

// TamperBaselineSnapshot resolves stable IDs only and serializes with reload.
// The returned data owns its memory and cannot mutate the live baseline.
func (r *Runtime) TamperBaselineSnapshot(id string, limit int) (TamperBaselineStatus, bool) {
	r.reloadMu.Lock()
	defer r.reloadMu.Unlock()
	status := TamperBaselineStatus{SiteID: id, Items: []TamperBaselineRow{}}
	for _, s := range r.Sites() {
		if s.Cfg.ID != id {
			continue
		}
		status.Enabled = s.Cfg.Tamper
		status.Available = s.tamper != nil
		status.PathGlobs = append([]string{}, s.Cfg.TamperGlob...)
		status.ScopeMode = "eligible_text_responses"
		if len(status.PathGlobs) > 0 {
			status.ScopeMode = "url_path_globs"
		}
		if s.tamper == nil {
			return status, true
		}
		base := s.tamper.Snapshot()
		keys := make([]string, 0, len(base))
		for path := range base {
			keys = append(keys, path)
		}
		sort.Strings(keys)
		status.Total = len(keys)
		if limit < 1 || limit > 1000 {
			limit = 1000
		}
		if len(keys) > limit {
			keys = keys[:limit]
			status.Truncated = true
		}
		for _, path := range keys {
			status.Items = append(status.Items, TamperBaselineRow{path, base[path]})
		}
		return status, true
	}
	return status, false
}

func IsTamperDisabled(err error) bool    { return err == errNoTamper }
func IsTamperSiteMissing(err error) bool { return err == errNoSite }

const errTamperUnavailable = tamperError("tamper baseline unavailable")

func IsTamperUnavailable(err error) bool { return err == errTamperUnavailable }

// ApproveTamperBaseline is the exact-ID admin variant of ApproveBaseline.
// Resolve and commit under one reload lock; a preflight snapshot alone cannot
// protect against removal or renaming between validation and approval.
func (r *Runtime) ApproveTamperBaseline(id, path string, body []byte) error {
	r.reloadMu.Lock()
	defer r.reloadMu.Unlock()
	for _, s := range r.Sites() {
		if s.Cfg.ID != id {
			continue
		}
		if !s.Cfg.Tamper {
			return errNoTamper
		}
		if s.tamper == nil {
			return errTamperUnavailable
		}
		if err := s.tamper.Approve(path, body); err != nil {
			return err
		}
		if r.tamperRestore != nil {
			r.tamperRestore.Store(s.Cfg.ID, path, s.tamper.Snapshot()[path], "", body)
		}
		return nil
	}
	return errNoSite
}
