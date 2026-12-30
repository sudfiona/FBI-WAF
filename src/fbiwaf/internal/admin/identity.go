package admin

import (
	"errors"
	"net/http"
	"strings"

	"fbiwaf/internal/config"
	"fbiwaf/internal/evidence"
	"fbiwaf/internal/fusion"
	"fbiwaf/internal/identity"
)

// identityGateway keeps restricted identities out of every legacy/root handler.
// The account snapshot is loaded on every request: no cached session can outlive
// disabling, revoking, expiring or narrowing an account in the current config.
func (s *Server) identityGateway(root http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cfg := s.rt.Config()
		if cfg == nil || !restrictedCredential(r, cfg) {
			root.ServeHTTP(w, r)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		defer func() {
			if rec := recover(); rec != nil {
				s.reportPanic(r, rec)
				v1Error(w, 500, "internal error")
			}
		}()
		ip, now := peerIP(r), s.now()
		key := "identity:" + ip.String()
		if !s.lim.allow(key, now) {
			w.Header().Set("Retry-After", "60")
			v1Error(w, 429, "too many authentication failures")
			return
		}
		if !v1AllowedIP(ip, cfg.Admin.ManagementAllowedCIDR) {
			s.lim.fail(key, now)
			v1Error(w, 403, "management address not allowed")
			return
		}
		p, ok := identity.Authenticate(cfg.Accounts, r, now)
		if !ok {
			s.lim.fail(key, now)
			v1Error(w, 401, "authentication required")
			return
		}
		s.lim.reset(key)
		if (p.Role != identity.RoleAuditor && p.Role != identity.RoleAnalyst) || r.Method != http.MethodGet {
			v1Error(w, 403, "restricted identity: operation denied")
			return
		}
		s.serveRestrictedIdentity(w, r, cfg, p)
	})
}

func restrictedCredential(r *http.Request, cfg *config.Config) bool {
	if user, _, ok := r.BasicAuth(); ok {
		return user != cfg.Admin.User && len(cfg.Accounts) > 0
	}
	h := r.Header.Get("Authorization")
	if strings.HasPrefix(strings.ToLower(h), "bearer ") {
		// Root Bearer remains compatible. Unknown/revoked account tokens never
		// fall through into a legacy endpoint or certificate-authenticated ingress.
		return len(cfg.Accounts) > 0 && !(len(cfg.Admin.APIToken) >= 32 && ConstantTimeEqual(h[7:], cfg.Admin.APIToken))
	}
	return false
}

func identityTenant(id string) string {
	if id == "" {
		return "default"
	}
	return id
}

func identityCanSite(cfg *config.Config, p identity.Principal, id string) bool {
	i := siteIndex(cfg, id)
	return i >= 0 && p.CanSite(id, identityTenant(cfg.Sites[i].TenantID))
}

func identityCanAlert(cfg *config.Config, p identity.Principal, a fusion.Alert) bool {
	i := siteIndex(cfg, a.SiteID)
	return i >= 0 && a.TenantID != "" && a.TenantID == identityTenant(cfg.Sites[i].TenantID) && p.CanSite(a.SiteID, a.TenantID)
}

func identitySiteRow(st config.Site) map[string]any {
	return map[string]any{"id": st.ID, "tenant_id": identityTenant(st.TenantID), "name": st.Name, "domains": st.Domains, "mode": st.Mode, "enable": st.Mode != config.ModeOff}
}

func identityTenants(cfg *config.Config, p *identity.Principal) []config.Tenant {
	rows := make([]config.Tenant, 0)
	seen := make(map[string]bool)
	allowed := func(id string) bool {
		if p == nil {
			return true
		}
		for _, grant := range p.TenantIDs {
			if grant == id {
				return true
			}
		}
		for _, st := range cfg.Sites {
			if identityTenant(st.TenantID) == id && p.CanSite(st.ID, id) {
				return true
			}
		}
		return false
	}
	for _, tenant := range cfg.Tenants {
		if allowed(tenant.ID) {
			rows = append(rows, tenant)
			seen[tenant.ID] = true
		}
	}
	if !seen["default"] && allowed("default") {
		rows = append(rows, config.Tenant{ID: "default", Name: "default"})
	}
	return rows
}

func (s *Server) v1RootIdentity(w http.ResponseWriter, r *http.Request, cfg *config.Config, path string) {
	if !v1Method(w, r, http.MethodGet) {
		return
	}
	switch path {
	case "/auth/me":
		v1JSON(w, 200, "ok", identity.Principal{ID: "root", User: cfg.Admin.User, Role: "admin"})
	case "/tenants":
		v1JSON(w, 200, "ok", map[string]any{"tenants": identityTenants(cfg, nil)})
	case "/accounts":
		rows := make([]map[string]any, 0, len(cfg.Accounts))
		for _, a := range cfg.Accounts {
			rows = append(rows, map[string]any{"id": a.ID, "username": a.Username, "role": a.Role, "tenant_ids": a.TenantIDs, "site_ids": a.SiteIDs, "disabled": a.Disabled, "expires_at": a.ExpiresAt})
		}
		v1JSON(w, 200, "ok", map[string]any{"accounts": rows, "management": "static_config"})
	}
}

func (s *Server) serveRestrictedIdentity(w http.ResponseWriter, r *http.Request, cfg *config.Config, p identity.Principal) {
	path := r.URL.Path
	switch {
	case path == "/api/v1/auth/me":
		v1JSON(w, 200, "ok", p)
	case path == "/api/v1/tenants":
		v1JSON(w, 200, "ok", map[string]any{"tenants": identityTenants(cfg, &p)})
	case path == "/api/v1/sites":
		rows := make([]map[string]any, 0)
		for _, st := range cfg.Sites {
			if identityCanSite(cfg, p, st.ID) {
				rows = append(rows, identitySiteRow(st))
			}
		}
		v1JSON(w, 200, "ok", map[string]any{"sites": rows})
	case strings.HasPrefix(path, "/api/v1/sites/"):
		id := strings.TrimPrefix(path, "/api/v1/sites/")
		if strings.Contains(id, "/") {
			v1Error(w, 403, "restricted identity: operation denied")
			return
		}
		if !identityCanSite(cfg, p, id) {
			v1Error(w, 404, "site not found")
			return
		}
		v1JSON(w, 200, "ok", identitySiteRow(cfg.Sites[siteIndex(cfg, id)]))
	case path == "/api/v1/alerts":
		s.identityAlerts(w, r, cfg, p)
	case strings.HasPrefix(path, "/api/v1/alerts/"):
		id := strings.TrimPrefix(path, "/api/v1/alerts/")
		if strings.Contains(id, "/") {
			v1Error(w, 403, "restricted identity: operation denied")
			return
		}
		center := s.fusionCenter()
		if center == nil {
			v1Error(w, 503, "fusion center unavailable")
			return
		}
		a, ok := center.AlertByID(id)
		if !ok || !identityCanAlert(cfg, p, a) {
			v1Error(w, 404, "alert not found")
			return
		}
		v1JSON(w, 200, "ok", map[string]any{"alert": identityAlertRow(a), "request_capture_available": false})
	case strings.HasPrefix(path, "/api/v1/evidence/"):
		if strings.Contains(strings.TrimPrefix(path, "/api/v1/evidence/"), "/") {
			v1Error(w, 403, "restricted identity: operation denied")
			return
		}
		s.identityEvidence(w, r, cfg, p, strings.TrimPrefix(path, "/api/v1/evidence/"))
	default:
		v1Error(w, 403, "restricted identity: operation denied")
	}
}

func identityAlertRow(a fusion.Alert) map[string]any {
	return map[string]any{"id": a.ID, "site_id": a.SiteID, "tenant_id": a.TenantID, "trace_id": a.TraceID, "verdict": a.Verdict, "risk_level": a.RiskLevel, "score": a.Score, "count": a.Count, "created_at": a.CreatedAt, "updated_at": a.UpdatedAt, "status": a.Status}
}

func (s *Server) identityAlerts(w http.ResponseWriter, r *http.Request, cfg *config.Config, p identity.Principal) {
	center := s.fusionCenter()
	if center == nil {
		v1Error(w, 503, "fusion center unavailable")
		return
	}
	start, e := v1QueryInt(r, "start_time", 0)
	if e != nil {
		v1Error(w, 400, e.Error())
		return
	}
	end, e := v1QueryInt(r, "end_time", 0)
	if e != nil || (end > 0 && end < start) {
		v1Error(w, 400, "invalid end_time")
		return
	}
	limit, e := v1QueryInt(r, "limit", 100)
	if e != nil || limit < 1 || limit > 1000 {
		v1Error(w, 400, "limit must be 1-1000")
		return
	}
	offset, e := v1QueryInt(r, "offset", 0)
	if e != nil || offset > 10000 {
		v1Error(w, 400, "invalid offset")
		return
	}
	q, total := r.URL.Query(), 0
	rows := make([]map[string]any, 0)
	for _, a := range center.Alerts() {
		// Authorize before user filters, total or pagination (no global count oracle).
		if !identityCanAlert(cfg, p, a) {
			continue
		}
		if status := q.Get("status"); status != "" && a.Status != status {
			continue
		}
		if trace := q.Get("trace_id"); trace != "" && a.TraceID != trace {
			continue
		}
		if id := q.Get("site_id"); id != "" && a.SiteID != id {
			continue
		}
		if start > 0 && a.CreatedAt.Unix() < start || end > 0 && a.CreatedAt.Unix() > end {
			continue
		}
		total++
		if int64(total) <= offset || int64(len(rows)) >= limit {
			continue
		}
		rows = append(rows, identityAlertRow(a))
	}
	v1JSON(w, 200, "ok", map[string]any{"alerts": rows, "total": total, "offset": offset, "limit": limit, "storage": "memory_bounded"})
}

func (s *Server) identityEvidence(w http.ResponseWriter, r *http.Request, cfg *config.Config, p identity.Principal, trace string) {
	if trace == "" || len(trace) > 128 || strings.ContainsAny(trace, "/\\") {
		v1Error(w, 404, "trace not found")
		return
	}
	rt, ok := s.rt.(interface{ EvidenceJournal() *evidence.Store })
	if !ok || rt.EvidenceJournal() == nil {
		v1Error(w, 503, "evidence journal unavailable")
		return
	}
	entries, err := rt.EvidenceJournal().Lookup(trace)
	if errors.Is(err, evidence.ErrBusy) {
		w.Header().Set("Retry-After", "1")
		v1Error(w, 429, "evidence verification busy")
		return
	}
	if err != nil {
		if errors.Is(err, evidence.ErrNotFound) || errors.Is(err, evidence.ErrQueryLimit) {
			v1Error(w, 404, "trace not found")
		} else {
			v1Error(w, 503, "evidence lookup unavailable")
		}
		return
	}
	visible := make([]map[string]any, 0, len(entries))
	for _, entry := range entries {
		record := entry.Record
		i := siteIndex(cfg, record.SiteID)
		if i < 0 || record.TenantID == "" || record.TenantID != identityTenant(cfg.Sites[i].TenantID) || !p.CanSite(record.SiteID, record.TenantID) {
			v1Error(w, 404, "trace not found")
			return
		}
		// Global sequence/hash links (including CorrectionOf) reveal unrelated
		// tenants' journal positions. Verification stays server-side; the
		// restricted representation is not a portable full-chain receipt.
		record.CorrectionOf = 0
		visible = append(visible, map[string]any{"time": entry.Time, "record": record})
	}
	if len(visible) == 0 {
		v1Error(w, 404, "trace not found")
		return
	}
	v1JSON(w, 200, "ok", map[string]any{"trace_id": trace, "scope": "authorized_local_decision_metadata", "verification_scope": "fsync_acknowledged_snapshot_prefix", "verification_by": "server", "client_chain_verification_available": false, "chain_verified": true, "evidence_status": "PARTIAL", "complete_trace_supported": false, "entries": visible})
}
