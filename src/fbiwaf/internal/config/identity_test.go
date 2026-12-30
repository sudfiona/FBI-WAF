package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fbiwaf/internal/bcrypt"
	"fbiwaf/internal/identity"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

func identityConfig() *Config {
	c := baseConfig()
	c.Tenants = []Tenant{{ID: "tenant-a", Name: "Tenant A"}, {ID: "tenant-b", Name: "Tenant B"}}
	c.Sites[0].TenantID = "tenant-a"
	digest := sha256.Sum256([]byte("config-test-token-at-least-32-bytes"))
	c.Accounts = []ManagementAccount{{ID: "reader", Username: "reader", TokenHash: hex.EncodeToString(digest[:]), Role: identity.RoleAuditor, TenantIDs: []string{"tenant-a"}, SiteIDs: []string{"s1"}}}
	return c
}

func TestValidateIdentityInvalidConfigurations(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Config)
	}{
		{"tenant ID", func(c *Config) { c.Tenants[0].ID = "../bad" }},
		{"tenant ID uppercase", func(c *Config) { c.Tenants[0].ID = "Tenant-A" }},
		{"duplicate tenant", func(c *Config) { c.Tenants = append(c.Tenants, c.Tenants[0]) }},
		{"tenant name", func(c *Config) { c.Tenants[0].Name = " " }},
		{"tenant name control", func(c *Config) { c.Tenants[0].Name = "a\nb" }},
		{"site tenant missing", func(c *Config) { c.Sites[0].TenantID = "unknown" }},
		{"site tenant noncanonical", func(c *Config) { c.Sites[0].TenantID = " tenant-a" }},
		{"account ID", func(c *Config) { c.Accounts[0].ID = "" }},
		{"duplicate account ID", func(c *Config) {
			a := c.Accounts[0]
			a.Username = "other"
			a.TokenHash = strings.Repeat("b", 64)
			c.Accounts = append(c.Accounts, a)
		}},
		{"duplicate username", func(c *Config) {
			a := c.Accounts[0]
			a.ID = "other"
			a.TokenHash = strings.Repeat("b", 64)
			c.Accounts = append(c.Accounts, a)
		}},
		{"case folded username", func(c *Config) {
			a := c.Accounts[0]
			a.ID = "other"
			a.Username = "READER"
			a.TokenHash = strings.Repeat("b", 64)
			c.Accounts = append(c.Accounts, a)
		}},
		{"root username", func(c *Config) { c.Accounts[0].Username = c.Admin.User }},
		{"root uppercase username", func(c *Config) { c.Accounts[0].Username = strings.ToUpper(c.Admin.User) }},
		{"username colon", func(c *Config) { c.Accounts[0].Username = "reader:other" }},
		{"empty credential", func(c *Config) { c.Accounts[0].TokenHash = "" }},
		{"plain password", func(c *Config) { c.Accounts[0].PasswordHash = "not-a-bcrypt-password" }},
		{"plain token", func(c *Config) { c.Accounts[0].TokenHash = "config-test-token-at-least-32-bytes" }},
		{"invalid token hash", func(c *Config) { c.Accounts[0].TokenHash = strings.Repeat("g", 64) }},
		{"token length", func(c *Config) { c.Accounts[0].TokenHash = strings.Repeat("a", 62) }},
		{"duplicate token", func(c *Config) {
			a := c.Accounts[0]
			a.ID = "other"
			a.Username = "other"
			a.TokenHash = strings.ToUpper(a.TokenHash)
			c.Accounts = append(c.Accounts, a)
		}},
		{"root token collision", func(c *Config) { c.Admin.APIToken = "config-test-token-at-least-32-bytes" }},
		{"operator unsupported", func(c *Config) { c.Accounts[0].Role = "operator" }},
		{"admin unsupported", func(c *Config) { c.Accounts[0].Role = "admin" }},
		{"empty scopes", func(c *Config) { c.Accounts[0].TenantIDs = nil; c.Accounts[0].SiteIDs = nil }},
		{"unknown tenant scope", func(c *Config) { c.Accounts[0].TenantIDs = []string{"unknown"} }},
		{"unknown site scope", func(c *Config) { c.Accounts[0].SiteIDs = []string{"unknown"} }},
		{"empty tenant scope", func(c *Config) { c.Accounts[0].TenantIDs = []string{""} }},
		{"empty site scope", func(c *Config) { c.Accounts[0].SiteIDs = []string{""} }},
		{"cross tenant site conflict", func(c *Config) { c.Accounts[0].TenantIDs = []string{"tenant-b"} }},
		{"duplicate scope", func(c *Config) { c.Accounts[0].TenantIDs = append(c.Accounts[0].TenantIDs, "tenant-a") }},
		{"non UTC expiry", func(c *Config) {
			c.Accounts[0].ExpiresAt = time.Date(2027, 1, 1, 0, 0, 0, 0, time.FixedZone("+8", 8*3600))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := identityConfig()
			tc.change(c)
			if err := ValidateIdentity(c); err == nil {
				t.Fatal("invalid IAM config accepted")
			}
			if err := Validate(c); err == nil {
				t.Fatal("IAM validation not wired into full config")
			}
		})
	}
	if ValidateIdentity(nil) == nil {
		t.Fatal("nil config accepted")
	}
}

func TestValidateIdentityLegacyScopesAndRoundTrip(t *testing.T) {
	if err := ValidateIdentity(baseConfig()); err != nil {
		t.Fatalf("legacy config changed: %v", err)
	}
	c := identityConfig()
	c.Accounts[0].ExpiresAt = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, role := range []string{identity.RoleAuditor, identity.RoleAnalyst} {
		c.Accounts[0].Role = role
		data, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Decode(data)
		if err != nil {
			t.Fatal(err)
		}
		if got.Accounts[0].Role != role || !got.Accounts[0].ExpiresAt.Equal(c.Accounts[0].ExpiresAt) || got.Sites[0].TenantID != "tenant-a" {
			t.Fatal("IAM roundtrip changed fields")
		}
		if !reflect.DeepEqual(got.Admin, c.Admin) {
			t.Fatal("root admin changed by IAM decode")
		}
	}
	c.Sites[0].TenantID = ""
	c.Accounts[0].TenantIDs = []string{identity.DefaultTenantID}
	if err := ValidateIdentity(c); err != nil {
		t.Fatalf("implicit default tenant rejected: %v", err)
	}
	c.Tenants = append(c.Tenants, Tenant{ID: identity.DefaultTenantID, Name: "Default"})
	if err := ValidateIdentity(c); err != nil {
		t.Fatalf("explicit default rejected: %v", err)
	}
	c.Accounts[0].TenantIDs = nil
	if err := ValidateIdentity(c); err != nil {
		t.Fatalf("site-only scope rejected: %v", err)
	}
	c.Accounts[0].SiteIDs = nil
	c.Accounts[0].TenantIDs = []string{"tenant-a"}
	if err := ValidateIdentity(c); err != nil {
		t.Fatalf("tenant-only scope rejected: %v", err)
	}
}

func TestValidateIdentityCredentialCostsAndExpiresAtJSON(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("valid-config-test-password"), identity.MinPasswordCost)
	if err != nil {
		t.Fatal(err)
	}
	c := identityConfig()
	c.Accounts[0].PasswordHash = string(hash)
	c.Accounts[0].TokenHash = ""
	if err := ValidateIdentity(c); err != nil {
		t.Fatal(err)
	}
	for _, cost := range []string{"04", "09", "16", "31"} {
		c.Accounts[0].PasswordHash = string(hash[:4]) + cost + string(hash[6:])
		if ValidateIdentity(c) == nil {
			t.Errorf("cost %s accepted", cost)
		}
	}
	c.Accounts[0].PasswordHash = string(hash)
	data, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, expiry := range []string{"2027-01-01T00:00:00Z", "2027-01-01T00:00:00+00:00"} {
		b := strings.Replace(string(data), "0001-01-01T00:00:00Z", expiry, 1)
		if _, err := Decode([]byte(b)); err != nil {
			t.Errorf("UTC timestamp rejected: %v", err)
		}
	}
	for _, expiry := range []string{"2027-01-01", "tomorrow", "2027-01-01T00:00:00+08:00"} {
		b := strings.Replace(string(data), "0001-01-01T00:00:00Z", expiry, 1)
		if _, err := Decode([]byte(b)); err == nil {
			t.Errorf("invalid expiry %q accepted", expiry)
		}
	}
}

func TestValidateIdentityCollectionLimits(t *testing.T) {
	c := baseConfig()
	for i := 0; i < identity.MaxTenants; i++ {
		c.Tenants = append(c.Tenants, Tenant{ID: fmt.Sprintf("t-%d", i), Name: fmt.Sprintf("Tenant %d", i)})
	}
	for i := 0; i < identity.MaxAccounts; i++ {
		digest := sha256.Sum256([]byte(fmt.Sprintf("unit-test-token-%d", i)))
		c.Accounts = append(c.Accounts, ManagementAccount{ID: fmt.Sprintf("reader-%d", i), Username: fmt.Sprintf("reader-%d", i), Role: identity.RoleAuditor, TokenHash: hex.EncodeToString(digest[:]), TenantIDs: []string{identity.DefaultTenantID}})
	}
	if err := ValidateIdentity(c); err != nil {
		t.Fatalf("256 bounds rejected: %v", err)
	}
	c.Tenants = append(c.Tenants, Tenant{ID: "overflow", Name: "Overflow"})
	if ValidateIdentity(c) == nil {
		t.Fatal("257 tenants accepted")
	}
	c.Tenants = c.Tenants[:identity.MaxTenants]
	a := c.Accounts[0]
	a.ID = "overflow"
	a.Username = "overflow"
	a.TokenHash = strings.Repeat("c", 64)
	c.Accounts = append(c.Accounts, a)
	if ValidateIdentity(c) == nil {
		t.Fatal("257 accounts accepted")
	}
}
