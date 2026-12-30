package config

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"

	"fbiwaf/internal/identity"
)

type Tenant = identity.Tenant
type ManagementAccount = identity.ManagementAccount

var identityID = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
var managementUsername = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.@-]{0,63}$`)

// ValidateIdentity validates only static subaccounts; legacy Admin credentials
// retain their existing validation/startup contract. default always exists as
// the implicit tenant for sites without tenant_id. Explicitly declaring it is
// optional. Tenant and explicit-site scopes form a union; when both are given,
// sites outside the listed tenants are rejected to avoid conflicting intent.
func ValidateIdentity(c *Config) error {
	if c == nil {
		return fmt.Errorf("identity: nil config")
	}
	var p Problems
	if len(c.Tenants) > identity.MaxTenants {
		p.Add("tenants: at most %d tenants", identity.MaxTenants)
	}
	if len(c.Accounts) > identity.MaxAccounts {
		p.Add("accounts: at most %d accounts", identity.MaxAccounts)
	}
	tenants := map[string]bool{identity.DefaultTenantID: true}
	declared := map[string]bool{}
	for i, t := range c.Tenants {
		at := fmt.Sprintf("tenants[%d]", i)
		if !identityID.MatchString(t.ID) {
			p.Add("%s.id: use 1-64 lowercase letters, digits, _ or -, starting with letter/digit", at)
		}
		if declared[t.ID] {
			p.Add("%s.id: duplicate tenant ID", at)
		}
		declared[t.ID] = true
		if strings.TrimSpace(t.Name) == "" || len(t.Name) > 256 || hasControl(t.Name) {
			p.Add("%s.name: required, at most 256 bytes, without control characters", at)
		}
		tenants[t.ID] = true
	}
	sites := map[string]string{}
	for i, s := range c.Sites {
		tenant := s.TenantID
		if tenant == "" {
			tenant = identity.DefaultTenantID
		}
		if !tenants[tenant] {
			p.Add("sites[%d].tenant_id: unknown tenant", i)
		}
		id := s.ID
		if id == "" {
			id = s.Name
		}
		sites[id] = tenant
	}
	ids := map[string]bool{}
	users := map[string]bool{strings.ToLower(strings.TrimSpace(c.Admin.User)): true}
	tokens := map[string]bool{}
	if c.Admin.APIToken != "" {
		rootTokenHash := sha256.Sum256([]byte(c.Admin.APIToken))
		tokens[hex.EncodeToString(rootTokenHash[:])] = true
	}
	for i, a := range c.Accounts {
		at := fmt.Sprintf("accounts[%d]", i)
		if !identityID.MatchString(a.ID) {
			p.Add("%s.id: use 1-64 lowercase letters, digits, _ or -, starting with letter/digit", at)
		}
		if ids[a.ID] {
			p.Add("%s.id: duplicate account ID", at)
		}
		ids[a.ID] = true
		if !managementUsername.MatchString(a.Username) {
			p.Add("%s.username: invalid management username", at)
		}
		user := strings.ToLower(a.Username)
		if users[user] {
			p.Add("%s.username: duplicate username or reserved root administrator", at)
		}
		users[user] = true
		if !identity.ValidRole(a.Role) {
			p.Add("%s.role: only auditor/analyst are supported (read-only)", at)
		}
		if a.PasswordHash == "" && a.TokenHash == "" {
			p.Add("%s: at least one credential hash is required", at)
		}
		if a.PasswordHash != "" {
			if err := identity.ValidatePasswordHash(a.PasswordHash); err != nil {
				p.Add("%s.password_hash: %v", at, err)
			}
		}
		if a.TokenHash != "" {
			hash, err := hex.DecodeString(a.TokenHash)
			if err != nil || len(hash) != 32 || len(a.TokenHash) != 64 {
				p.Add("%s.token_hash: must be 64 hex SHA-256 characters", at)
			}
			key := strings.ToLower(a.TokenHash)
			if tokens[key] {
				p.Add("%s.token_hash: duplicate bearer credential", at)
			}
			tokens[key] = true
		}
		if !a.ExpiresAt.IsZero() {
			_, offset := a.ExpiresAt.Zone()
			if offset != 0 || a.ExpiresAt.Year() < 1 || a.ExpiresAt.Year() > 9999 {
				p.Add("%s.expires_at: must be a UTC RFC3339 timestamp", at)
			}
		}
		if len(a.TenantIDs) == 0 && len(a.SiteIDs) == 0 {
			p.Add("%s: at least one tenant_ids or site_ids scope is required", at)
		}
		if len(a.TenantIDs) > identity.MaxTenants || len(a.SiteIDs) > len(c.Sites) {
			p.Add("%s: too many scopes", at)
		}
		scopeTenants := map[string]bool{}
		for _, id := range a.TenantIDs {
			if !tenants[id] {
				p.Add("%s.tenant_ids: unknown tenant %q", at, id)
			}
			if scopeTenants[id] {
				p.Add("%s.tenant_ids: duplicate tenant scope", at)
			}
			scopeTenants[id] = true
		}
		scopeSites := map[string]bool{}
		for _, id := range a.SiteIDs {
			tenant, exists := sites[id]
			if !exists || id == "" {
				p.Add("%s.site_ids: unknown site %q", at, id)
			} else if len(scopeTenants) > 0 && !scopeTenants[tenant] {
				p.Add("%s.site_ids: site %q conflicts with tenant_ids", at, id)
			}
			if scopeSites[id] {
				p.Add("%s.site_ids: duplicate site scope", at)
			}
			scopeSites[id] = true
		}
	}
	return p.Err()
}
