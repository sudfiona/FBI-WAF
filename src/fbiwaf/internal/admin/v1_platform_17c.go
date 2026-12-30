package admin

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/bcrypt"
	"fbiwaf/internal/config"
	"fbiwaf/internal/ipgroups"
	"fbiwaf/internal/siteauth"
	"fbiwaf/internal/syslog"
)

type platform17CRuntime interface {
	IPGroupsManager() *ipgroups.Manager
	SiteAuthManager() *siteauth.Manager
	SyslogSender() *syslog.Sender
}

func (s *Server) platform17C() platform17CRuntime {
	if rt, ok := s.rt.(platform17CRuntime); ok {
		return rt
	}
	return nil
}

// --- Batch 6: 17C.10 IP Groups & ACL Policy / Malicious JA4 ---

func (s *Server) v1IPGroups(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, "GET", "PUT") {
		return
	}
	cfg := s.rt.Config()
	if r.Method == "GET" {
		var groups []config.IPGroup
		var stats ipgroups.Stats
		if p := s.platform17C(); p != nil && p.IPGroupsManager() != nil {
			groups = p.IPGroupsManager().ListGroups()
			stats = p.IPGroupsManager().Stats()
		} else {
			groups = ipgroups.BuiltinGroups()
		}
		v1JSON(w, 200, "ok", map[string]any{
			"groups":     groups,
			"references": ipgroups.ReferencedGroupIDs(cfg),
			"stats":      stats,
		})
		return
	}

	var in struct {
		Groups []config.IPGroup `json:"groups"`
	}
	if !v1Decode(w, r, &in) {
		return
	}
	// Reject removing a group that is still referenced by ACLPolicy (17C.10.2).
	refs := ipgroups.ReferencedGroupIDs(cfg)
	newSet := make(map[string]bool, len(in.Groups))
	for _, g := range in.Groups {
		newSet[g.ID] = true
	}
	for _, bg := range ipgroups.BuiltinGroups() {
		newSet[bg.ID] = true
	}
	for refID, where := range refs {
		if !newSet[refID] {
			v1Error(w, 409, fmt.Sprintf("ip group %q is still referenced by %s", refID, strings.Join(where, ",")))
			return
		}
	}
	// Strip built-in read-only groups from persisted custom list.
	customOnly := make([]config.IPGroup, 0, len(in.Groups))
	for _, g := range in.Groups {
		if g.ReadOnly || g.Kind == "builtin" {
			continue
		}
		customOnly = append(customOnly, g)
	}
	if err := config.ValidateIPGroups(customOnly); err != nil {
		v1Error(w, 400, err.Error())
		return
	}
	err := s.mutate(func(c *config.Config) error {
		c.IPGroups = customOnly
		return nil
	})
	if err == nil && s.rt.Log() != nil {
		s.rt.Log().Write(audit.Event{Kind: "management", Action: "ip_groups_update", Msg: fmt.Sprintf("custom_groups=%d", len(customOnly))})
	}
	s.v1Mutation(w, err, map[string]any{"groups": customOnly})
}

func (s *Server) v1ACLPolicy(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, "GET", "PUT") {
		return
	}
	cfg := s.rt.Config()
	if r.Method == "GET" {
		var stats ipgroups.Stats
		if p := s.platform17C(); p != nil && p.IPGroupsManager() != nil {
			stats = p.IPGroupsManager().Stats()
		}
		v1JSON(w, 200, "ok", map[string]any{
			"policy": config.EffectiveACLPolicy(cfg.ACLPolicy),
			"stats":  stats,
		})
		return
	}
	var in config.ACLPolicy
	if !v1Decode(w, r, &in) {
		return
	}
	if err := config.ValidateACLPolicy(&in); err != nil {
		v1Error(w, 400, err.Error())
		return
	}
	err := s.mutate(func(c *config.Config) error {
		cp := in
		c.ACLPolicy = &cp
		return nil
	})
	if err == nil && s.rt.Log() != nil {
		s.rt.Log().Write(audit.Event{Kind: "management", Action: "acl_policy_update", Msg: fmt.Sprintf("priority=%s ja4=%s", in.Priority, in.MaliciousJA4Mode)})
	}
	s.v1Mutation(w, err, config.EffectiveACLPolicy(&in))
}

// --- Batch 8: 17C.7 Site Identity Auth & Approvals ---

func (s *Server) v1SiteAuth(w http.ResponseWriter, r *http.Request, siteID string) {
	if !v1Method(w, r, "GET", "PUT") {
		return
	}
	cfg := s.rt.Config()
	idx := siteIndex(cfg, siteID)
	if idx < 0 {
		v1Error(w, 404, "site not found")
		return
	}
	if r.Method == "GET" {
		eff := config.EffectiveSiteAuth(cfg.Sites[idx].SiteAuth)
		// Redact password hashes on read.
		for i := range eff.Users {
			eff.Users[i].PasswordHash = RedactedPassword
		}
		v1JSON(w, 200, "ok", map[string]any{"site_id": siteID, "config": eff})
		return
	}
	var in struct {
		Enabled            bool                            `json:"enabled"`
		Mode               string                          `json:"mode"`
		PathPrefixes       []string                        `json:"path_prefixes"`
		UseUnifiedSSO      bool                            `json:"use_unified_sso"`
		SessionTTLSec      int                             `json:"session_ttl_sec"`
		MaxFailAttempts    int                             `json:"max_fail_attempts"`
		LockoutSec         int                             `json:"lockout_sec"`
		LoginTitle         string                          `json:"login_title"`
		AllowAccessRequest bool                            `json:"allow_access_request"`
		Users              []struct {
			Username     string `json:"username"`
			Password     string `json:"password,omitempty"`
			PasswordHash string `json:"password_hash,omitempty"`
			DisplayName  string `json:"display_name,omitempty"`
			Disabled     bool   `json:"disabled,omitempty"`
		} `json:"users"`
		Providers []config.IdentityProviderConfig `json:"providers"`
	}
	if !v1Decode(w, r, &in) {
		return
	}
	existingHashes := make(map[string]string)
	if cfg.Sites[idx].SiteAuth != nil {
		for _, u := range cfg.Sites[idx].SiteAuth.Users {
			existingHashes[strings.ToLower(u.Username)] = u.PasswordHash
		}
	}
	users := make([]config.SiteAuthUser, 0, len(in.Users))
	for _, u := range in.Users {
		hash := strings.TrimSpace(u.PasswordHash)
		if u.Password != "" {
			b, err := bcrypt.GenerateFromPassword([]byte(u.Password), 10)
			if err != nil {
				v1Error(w, 500, "failed to hash password")
				return
			}
			hash = string(b)
		} else if hash == "" || hash == RedactedPassword {
			hash = existingHashes[strings.ToLower(strings.TrimSpace(u.Username))]
		}
		users = append(users, config.SiteAuthUser{
			Username:     strings.TrimSpace(u.Username),
			PasswordHash: hash,
			DisplayName:  strings.TrimSpace(u.DisplayName),
			Disabled:     u.Disabled,
		})
	}
	next := config.SiteAuthConfig{
		Enabled:            in.Enabled,
		Mode:               in.Mode,
		PathPrefixes:       in.PathPrefixes,
		UseUnifiedSSO:      in.UseUnifiedSSO,
		SessionTTLSec:      in.SessionTTLSec,
		MaxFailAttempts:    in.MaxFailAttempts,
		LockoutSec:         in.LockoutSec,
		LoginTitle:         in.LoginTitle,
		AllowAccessRequest: in.AllowAccessRequest,
		Users:              users,
		Providers:          in.Providers,
	}
	if err := config.ValidateSiteAuth(&next); err != nil {
		v1Error(w, 400, err.Error())
		return
	}
	err := s.mutate(func(c *config.Config) error {
		i := siteIndex(c, siteID)
		if i < 0 {
			return errNotFound
		}
		cp := next
		c.Sites[i].SiteAuth = &cp
		return nil
	})
	if err == nil && s.rt.Log() != nil {
		s.rt.Log().Write(audit.Event{Kind: "management", Action: "site_auth_update", Site: siteID, Msg: fmt.Sprintf("enabled=%v sso=%v users=%d", next.Enabled, next.UseUnifiedSSO, len(users))})
	}
	resp := config.EffectiveSiteAuth(&next)
	for i := range resp.Users {
		resp.Users[i].PasswordHash = RedactedPassword
	}
	s.v1Mutation(w, err, resp)
}

func (s *Server) v1SiteAuthApprovals(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, "GET") {
		return
	}
	p := s.platform17C()
	if p == nil || p.SiteAuthManager() == nil {
		v1Error(w, 501, "site auth runtime unavailable")
		return
	}
	siteID := strings.TrimSpace(r.URL.Query().Get("site_id"))
	items := p.SiteAuthManager().ListApprovals(siteID)
	v1JSON(w, 200, "ok", map[string]any{"total": len(items), "items": items})
}

func (s *Server) v1SiteAuthApprovalsDecide(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, "POST") {
		return
	}
	p := s.platform17C()
	if p == nil || p.SiteAuthManager() == nil {
		v1Error(w, 501, "site auth runtime unavailable")
		return
	}
	var in struct {
		ID      string `json:"id"`
		Approve bool   `json:"approve"`
		Note    string `json:"note"`
	}
	if !v1Decode(w, r, &in) {
		return
	}
	ap, ok := p.SiteAuthManager().DecideApproval(strings.TrimSpace(in.ID), in.Approve, in.Note, time.Now())
	if !ok {
		v1Error(w, 404, "approval request not found")
		return
	}
	if s.rt.Log() != nil {
		s.rt.Log().Write(audit.Event{Kind: "management", Action: "SITE_AUTH_APPROVAL", Site: ap.SiteID, Msg: fmt.Sprintf("id=%s user=%s status=%s", ap.ID, ap.Username, ap.Status)})
	}
	v1JSON(w, 200, "ok", ap)
}

// --- Batch 9: 17A.6 Maintenance Mode, 17C.14 Syslog & Notify Policy, 17C.15 Data Retention ---

func (s *Server) v1SiteMaintenance(w http.ResponseWriter, r *http.Request, siteID string) {
	if !v1Method(w, r, "GET", "PUT") {
		return
	}
	cfg := s.rt.Config()
	idx := siteIndex(cfg, siteID)
	if idx < 0 {
		v1Error(w, 404, "site not found")
		return
	}
	if r.Method == "GET" {
		cur := config.MaintenanceConfig{}
		if cfg.Sites[idx].Maintenance != nil {
			cur = *cfg.Sites[idx].Maintenance
		}
		v1JSON(w, 200, "ok", map[string]any{"site_id": siteID, "maintenance": cur})
		return
	}
	var in struct {
		Enabled    bool   `json:"enabled"`
		Mode       string `json:"mode"`
		TTLMinutes int    `json:"ttl_minutes"`
		ExpiresAt  string `json:"expires_at"`
		Reason     string `json:"reason"`
		Operator   string `json:"operator"`
		Confirm    bool   `json:"confirm"`
	}
	if !v1Decode(w, r, &in) {
		return
	}
	if in.Enabled && !in.Confirm {
		v1Error(w, 400, "enabling maintenance mode requires confirm=true")
		return
	}
	exp := strings.TrimSpace(in.ExpiresAt)
	if in.Enabled && exp == "" && in.TTLMinutes > 0 {
		exp = time.Now().UTC().Add(time.Duration(in.TTLMinutes) * time.Minute).Format(time.RFC3339)
	}
	mc := config.MaintenanceConfig{
		Enabled:   in.Enabled,
		Mode:      in.Mode,
		ExpiresAt: exp,
		Reason:    strings.TrimSpace(in.Reason),
		Operator:  strings.TrimSpace(in.Operator),
	}
	if err := config.ValidateMaintenance(&mc); err != nil {
		v1Error(w, 400, err.Error())
		return
	}
	err := s.mutate(func(c *config.Config) error {
		i := siteIndex(c, siteID)
		if i < 0 {
			return errNotFound
		}
		cp := mc
		c.Sites[i].Maintenance = &cp
		return nil
	})
	if err == nil && s.rt.Log() != nil {
		s.rt.Log().Write(audit.Event{Kind: "management", Action: "SITE_MAINTENANCE_UPDATE", Site: siteID, Msg: fmt.Sprintf("enabled=%v mode=%s expires=%s", mc.Enabled, mc.Mode, mc.ExpiresAt)})
	}
	s.v1Mutation(w, err, mc)
}

func (s *Server) v1SystemSyslog(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, "GET", "PUT") {
		return
	}
	cfg := s.rt.Config()
	if r.Method == "GET" {
		cur := config.SyslogConfig{}
		if cfg.Syslog != nil {
			cur = *cfg.Syslog
		}
		var stats syslog.Stats
		if p := s.platform17C(); p != nil && p.SyslogSender() != nil {
			stats = p.SyslogSender().Stats()
		}
		v1JSON(w, 200, "ok", map[string]any{"config": cur, "stats": stats})
		return
	}
	var in config.SyslogConfig
	if !v1Decode(w, r, &in) {
		return
	}
	if err := config.ValidateSyslog(&in); err != nil {
		v1Error(w, 400, err.Error())
		return
	}
	err := s.mutate(func(c *config.Config) error {
		cp := in
		c.Syslog = &cp
		return nil
	})
	if err == nil && s.rt.Log() != nil {
		s.rt.Log().Write(audit.Event{Kind: "management", Action: "SYSLOG_UPDATE", Msg: fmt.Sprintf("enabled=%v addr=%s format=%s", in.Enabled, in.Address, in.Format)})
	}
	s.v1Mutation(w, err, in)
}

func (s *Server) v1SystemRetention(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, "GET", "PUT") {
		return
	}
	cfg := s.rt.Config()
	if r.Method == "GET" {
		v1JSON(w, 200, "ok", map[string]any{
			"retention":    config.EffectiveDataRetention(cfg.DataRetention),
			"notify_rules": cfg.NotifyRules,
		})
		return
	}
	var in struct {
		Retention   *config.DataRetentionConfig `json:"retention"`
		NotifyRules []config.NotifyRule         `json:"notify_rules"`
	}
	if !v1Decode(w, r, &in) {
		return
	}
	if err := config.ValidateDataRetention(in.Retention); err != nil {
		v1Error(w, 400, err.Error())
		return
	}
	err := s.mutate(func(c *config.Config) error {
		if in.Retention != nil {
			cp := *in.Retention
			c.DataRetention = &cp
		}
		if in.NotifyRules != nil {
			c.NotifyRules = in.NotifyRules
		}
		return nil
	})
	if err == nil && s.rt.Log() != nil {
		s.rt.Log().Write(audit.Event{Kind: "management", Action: "DATA_RETENTION_UPDATE", Msg: "updated retention and notify policy"})
	}
	s.v1Mutation(w, err, map[string]any{
		"retention":    config.EffectiveDataRetention(in.Retention),
		"notify_rules": in.NotifyRules,
	})
}
