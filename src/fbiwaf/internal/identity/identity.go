// Package identity implements static, read-only management identities. It does
// not depend on configuration or the legacy root administrator's credentials.
package identity

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"

	"fbiwaf/internal/bcrypt"
	"fbiwaf/internal/pwcrypto"
)

const (
	DefaultTenantID = "default"
	RoleAuditor     = "auditor"
	RoleAnalyst     = "analyst"
	MinPasswordCost = 10
	MaxPasswordCost = 15
	MaxAccounts     = 256
	MaxTenants      = 256
)

type Tenant struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// ManagementAccount stores only credential hashes. ExpiresAt is an optional
// UTC RFC3339 timestamp in JSON; its zero value means no expiration.
type ManagementAccount struct {
	ID           string    `json:"id"`
	Username     string    `json:"username"`
	PasswordHash string    `json:"password_hash,omitempty"`
	TokenHash    string    `json:"token_hash,omitempty"`
	Role         string    `json:"role"`
	TenantIDs    []string  `json:"tenant_ids,omitempty"`
	SiteIDs      []string  `json:"site_ids,omitempty"`
	Disabled     bool      `json:"disabled,omitempty"`
	ExpiresAt    time.Time `json:"expires_at,omitempty"`
}

// Principal is a credential-free snapshot. Neither role grants global access
// or permission to mutate configuration; management handlers enforce read-only
// route policy separately.
type Principal struct {
	ID        string   `json:"id"`
	User      string   `json:"user"`
	Role      string   `json:"role"`
	TenantIDs []string `json:"tenant_ids,omitempty"`
	SiteIDs   []string `json:"site_ids,omitempty"`
}

func ValidRole(role string) bool { return role == RoleAuditor || role == RoleAnalyst }

// CanSite grants the union of explicitly assigned tenants and sites. Empty
// scopes never mean all. Callers must resolve siteID and tenantID from a trusted
// site inventory, not from caller-supplied tenant claims. Legacy sites with no
// tenant belong to default. Unknown roles and empty site IDs fail closed.
func (p Principal) CanSite(siteID, tenantID string) bool {
	if !ValidRole(p.Role) || p.ID == "" || siteID == "" {
		return false
	}
	if tenantID == "" {
		tenantID = DefaultTenantID
	}
	for _, id := range p.TenantIDs {
		if id == tenantID {
			return true
		}
	}
	for _, id := range p.SiteIDs {
		if id != "" && id == siteID {
			return true
		}
	}
	return false
}

// CanAccessSite is an explicit alias for CanSite for management integrations.
func (p Principal) CanAccessSite(siteID, tenantID string) bool { return p.CanSite(siteID, tenantID) }

// ValidatePasswordHash checks either a military-grade $fbi-mil$v1$ encrypted
// envelope or legacy bcrypt syntax and cost without computing the KDF.
func ValidatePasswordHash(hash string) error {
	if pwcrypto.IsMilitaryEnvelope(hash) {
		return pwcrypto.ValidateEnvelope(hash)
	}
	if len(hash) != 60 || !(strings.HasPrefix(hash, "$2a$") || strings.HasPrefix(hash, "$2b$") || strings.HasPrefix(hash, "$2y$")) || hash[6] != '$' {
		return errors.New("must be a military-grade ($fbi-mil$v1$) or bcrypt ($2a$/$2b$/$2y$) credential hash")
	}
	if hash[4] < '0' || hash[4] > '9' || hash[5] < '0' || hash[5] > '9' {
		return errors.New("invalid bcrypt cost")
	}
	cost := int(hash[4]-'0')*10 + int(hash[5]-'0')
	if cost < MinPasswordCost || cost > MaxPasswordCost {
		return errors.New("bcrypt cost must be between 10 and 15")
	}
	enc := base64.NewEncoding("./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789").WithPadding(base64.NoPadding).Strict()
	salt, err := enc.DecodeString(hash[7:29])
	if err != nil || len(salt) != 16 {
		return errors.New("invalid bcrypt salt")
	}
	digest, err := enc.DecodeString(hash[29:])
	if err != nil || len(digest) != 23 {
		return errors.New("invalid bcrypt digest")
	}
	return nil
}

func active(a ManagementAccount, now time.Time) bool {
	return a.ID != "" && a.Username != "" && ValidRole(a.Role) && !a.Disabled &&
		(a.ExpiresAt.IsZero() || now.Before(a.ExpiresAt)) && (len(a.TenantIDs) > 0 || len(a.SiteIDs) > 0)
}

func principal(a ManagementAccount) Principal {
	return Principal{ID: a.ID, User: a.Username, Role: a.Role, TenantIDs: append([]string(nil), a.TenantIDs...), SiteIDs: append([]string(nil), a.SiteIDs...)}
}

// Public, fixed cost-10 padding hash, never an account credential. Missing or
// inactive Basic users still incur one standard bcrypt comparison. Configured
// costs 10-15 can differ, so this is not a claim of constant-time authentication.
const dummyPasswordHash = "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"

// Authenticate checks exactly one Basic username/password or Bearer credential.
// Basic selects by username before running one real or dummy bcrypt comparison
// (not one per configured account). Bearer hashes a 32-512 byte opaque token once;
// only SHA-256 hex digests are stored. now is explicit for deterministic expiry
// tests. No fallback to root or plaintext credentials is performed here.
func Authenticate(accounts []ManagementAccount, r *http.Request, now time.Time) (Principal, bool) {
	if r == nil || len(accounts) > MaxAccounts || len(r.Header.Values("Authorization")) != 1 {
		return Principal{}, false
	}
	scheme, credential, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || credential == "" {
		return Principal{}, false
	}
	if strings.EqualFold(scheme, "Basic") {
		user, pass, ok := r.BasicAuth()
		if !ok || len(pass) == 0 || len(pass) > pwcrypto.MaxPasswordBytes {
			return Principal{}, false
		}
		found := -1
		duplicate := false
		for i := range accounts {
			if accounts[i].Username == user {
				if found >= 0 {
					duplicate = true
				}
				found = i
			}
		}
		var a ManagementAccount
		hash := dummyPasswordHash
		eligible := false
		if found >= 0 && !duplicate {
			a = accounts[found]
			eligible = active(a, now) && ValidatePasswordHash(a.PasswordHash) == nil
			if eligible {
				hash = a.PasswordHash
			}
		}
		if pwcrypto.IsMilitaryEnvelope(hash) {
			matched, _ := pwcrypto.Verify(hash, pass)
			if !eligible || !matched {
				return Principal{}, false
			}
			return principal(a), true
		}
		if len(pass) > 72 {
			pwcrypto.DummyVerify(pass)
			return Principal{}, false
		}
		if strings.HasPrefix(hash, "$2y$") {
			hash = "$2b$" + hash[4:]
		}
		err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(pass))
		if !eligible || err != nil {
			return Principal{}, false
		}
		return principal(a), true
	}
	if !strings.EqualFold(scheme, "Bearer") || len(credential) < 32 || len(credential) > 512 || strings.ContainsAny(credential, " \t\r\n") {
		return Principal{}, false
	}
	digest := sha256.Sum256([]byte(credential))
	found := -1
	for i := range accounts {
		hash, err := hex.DecodeString(accounts[i].TokenHash)
		if err == nil && len(hash) == sha256.Size && subtle.ConstantTimeCompare(digest[:], hash) == 1 {
			if found >= 0 {
				return Principal{}, false
			}
			found = i
		}
	}
	if found < 0 || !active(accounts[found], now) {
		return Principal{}, false
	}
	return principal(accounts[found]), true
}
