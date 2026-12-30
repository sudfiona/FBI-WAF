package config

import (
	"fmt"
	"strings"
)

// 17C.7 Site Identity Authentication & Unified SSO configuration.
const (
	DefaultSiteAuthTTLSec     = 28800  // 8 hours
	MaxSiteAuthTTLSec         = 604800 // 7 days
	DefaultSiteAuthMaxFails   = 5
	DefaultSiteAuthLockoutSec = 900 // 15 minutes
)

// SiteAuthUser defines one local authenticated user for a protected site (F01).
// Passwords MUST be stored as bcrypt hashes ($2a$/$2b$/$2y$), never plaintext.
type SiteAuthUser struct {
	Username     string `json:"username"`
	PasswordHash string `json:"password_hash"`
	DisplayName  string `json:"display_name,omitempty"`
	Disabled     bool   `json:"disabled,omitempty"`
}

// IdentityProviderConfig describes an external identity provider (F02–F08).
type IdentityProviderConfig struct {
	ID        string `json:"id"`
	Type      string `json:"type"` // oidc|cas|ldap|dingtalk|wecom|wechat|github
	Name      string `json:"name"`
	IssuerURL string `json:"issuer_url,omitempty"`
	ClientID  string `json:"client_id,omitempty"`
	SecretRef string `json:"secret_ref,omitempty"`
	Enabled   bool   `json:"enabled"`
}

// SiteAuthConfig configures 17C.7 per-site authentication and unified SSO participation.
type SiteAuthConfig struct {
	Enabled            bool                     `json:"enabled"`
	Mode               string                   `json:"mode,omitempty"` // all|conditional|skip_conditional
	PathPrefixes       []string                 `json:"path_prefixes,omitempty"`
	UseUnifiedSSO      bool                     `json:"use_unified_sso,omitempty"`
	SessionTTLSec      int                      `json:"session_ttl_sec,omitempty"`
	MaxFailAttempts    int                      `json:"max_fail_attempts,omitempty"`
	LockoutSec         int                      `json:"lockout_sec,omitempty"`
	LoginTitle         string                   `json:"login_title,omitempty"`
	AllowAccessRequest bool                     `json:"allow_access_request,omitempty"`
	Users              []SiteAuthUser           `json:"users,omitempty"`
	Providers          []IdentityProviderConfig `json:"providers,omitempty"`
}

var validIDPTypes = map[string]bool{
	"oidc": true, "cas": true, "ldap": true,
	"dingtalk": true, "wecom": true, "wechat": true, "github": true,
}

// EffectiveSiteAuth fills safe defaults for SiteAuthConfig.
func EffectiveSiteAuth(in *SiteAuthConfig) SiteAuthConfig {
	out := SiteAuthConfig{
		Mode:            "all",
		SessionTTLSec:   DefaultSiteAuthTTLSec,
		MaxFailAttempts: DefaultSiteAuthMaxFails,
		LockoutSec:      DefaultSiteAuthLockoutSec,
		LoginTitle:      "站点身份认证",
	}
	if in == nil {
		return out
	}
	out.Enabled = in.Enabled
	if m := strings.ToLower(strings.TrimSpace(in.Mode)); m != "" {
		out.Mode = m
	}
	out.PathPrefixes = append([]string(nil), in.PathPrefixes...)
	out.UseUnifiedSSO = in.UseUnifiedSSO
	if in.SessionTTLSec > 0 {
		out.SessionTTLSec = in.SessionTTLSec
	}
	if in.MaxFailAttempts > 0 {
		out.MaxFailAttempts = in.MaxFailAttempts
	}
	if in.LockoutSec > 0 {
		out.LockoutSec = in.LockoutSec
	}
	if strings.TrimSpace(in.LoginTitle) != "" {
		out.LoginTitle = strings.TrimSpace(in.LoginTitle)
	}
	out.AllowAccessRequest = in.AllowAccessRequest
	out.Users = append([]SiteAuthUser(nil), in.Users...)
	out.Providers = append([]IdentityProviderConfig(nil), in.Providers...)
	return out
}

// ValidateSiteAuth validates SiteAuthConfig bounds and hash hygiene (17B.9 / 17C.7.4).
func ValidateSiteAuth(cfg *SiteAuthConfig) error {
	if cfg == nil {
		return nil
	}
	mode := strings.ToLower(strings.TrimSpace(cfg.Mode))
	if mode != "" && mode != "all" && mode != "conditional" && mode != "skip_conditional" {
		return fmt.Errorf("site_auth.mode %q must be all, conditional, or skip_conditional", cfg.Mode)
	}
	if cfg.SessionTTLSec != 0 && (cfg.SessionTTLSec < 60 || cfg.SessionTTLSec > MaxSiteAuthTTLSec) {
		return fmt.Errorf("site_auth.session_ttl_sec must be between 60 and %d", MaxSiteAuthTTLSec)
	}
	if cfg.MaxFailAttempts != 0 && (cfg.MaxFailAttempts < 1 || cfg.MaxFailAttempts > 100) {
		return fmt.Errorf("site_auth.max_fail_attempts must be between 1 and 100")
	}
	if cfg.LockoutSec != 0 && (cfg.LockoutSec < 30 || cfg.LockoutSec > 86400) {
		return fmt.Errorf("site_auth.lockout_sec must be between 30 and 86400")
	}
	seenUsers := make(map[string]bool, len(cfg.Users))
	for i, u := range cfg.Users {
		name := strings.TrimSpace(u.Username)
		if name == "" {
			return fmt.Errorf("site_auth.users[%d].username is required", i)
		}
		if seenUsers[strings.ToLower(name)] {
			return fmt.Errorf("site_auth.users[%d].username %q is duplicated", i, name)
		}
		seenUsers[strings.ToLower(name)] = true
		h := strings.TrimSpace(u.PasswordHash)
		if !strings.HasPrefix(h, "$2a$") && !strings.HasPrefix(h, "$2b$") && !strings.HasPrefix(h, "$2y$") {
			return fmt.Errorf("site_auth.users[%d].password_hash must be a bcrypt hash ($2a$/$2b$/$2y$)", i)
		}
	}
	for i, p := range cfg.Providers {
		if strings.TrimSpace(p.ID) == "" {
			return fmt.Errorf("site_auth.providers[%d].id is required", i)
		}
		if !validIDPTypes[strings.ToLower(strings.TrimSpace(p.Type))] {
			return fmt.Errorf("site_auth.providers[%d].type %q is invalid", i, p.Type)
		}
	}
	return nil
}
