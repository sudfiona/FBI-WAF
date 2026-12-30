package identity

import (
	"crypto/sha256"
	"encoding/hex"
	"fbiwaf/internal/bcrypt"
	"fbiwaf/internal/pwcrypto"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const testPassword = "IAM-unit-test-password"
const testToken = "IAM-unit-test-token-32-bytes-or-more"

func testAccount(t *testing.T) ManagementAccount {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte(testPassword), MinPasswordCost)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(testToken))
	return ManagementAccount{ID: "reader", Username: "reader", PasswordHash: string(hash), TokenHash: hex.EncodeToString(digest[:]), Role: RoleAuditor, TenantIDs: []string{"tenant-a"}, SiteIDs: []string{"site-a"}}
}

func TestAuthenticateCredentialsAndExpiry(t *testing.T) {
	a := testAccount(t)
	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name, scheme, user, secret string
		change                     func(*ManagementAccount)
		want                       bool
	}{
		{name: "basic", scheme: "Basic", user: a.Username, secret: testPassword, want: true},
		{name: "bearer", scheme: "Bearer", secret: testToken, want: true},
		{name: "bearer case insensitive", scheme: "bEaReR", secret: testToken, want: true},
		{name: "upper digest", scheme: "Bearer", secret: testToken, change: func(a *ManagementAccount) { a.TokenHash = strings.ToUpper(a.TokenHash) }, want: true},
		{name: "wrong password", scheme: "Basic", user: a.Username, secret: "wrong"},
		{name: "unknown username", scheme: "Basic", user: "nobody", secret: testPassword},
		{name: "case sensitive username", scheme: "Basic", user: "READER", secret: testPassword},
		{name: "wrong token", scheme: "Bearer", secret: testToken + "wrong"},
		{name: "hash is not token", scheme: "Bearer", secret: a.TokenHash},
		{name: "plain password rejected", scheme: "Basic", user: a.Username, secret: testPassword, change: func(a *ManagementAccount) { a.PasswordHash = testPassword }},
		{name: "disabled basic", scheme: "Basic", user: a.Username, secret: testPassword, change: func(a *ManagementAccount) { a.Disabled = true }},
		{name: "expired basic", scheme: "Basic", user: a.Username, secret: testPassword, change: func(a *ManagementAccount) { a.ExpiresAt = now.Add(-time.Second) }},
		{name: "at expiry basic", scheme: "Basic", user: a.Username, secret: testPassword, change: func(a *ManagementAccount) { a.ExpiresAt = now }},
		{name: "token only basic", scheme: "Basic", user: a.Username, secret: testPassword, change: func(a *ManagementAccount) { a.PasswordHash = "" }},
		{name: "disabled bearer", scheme: "Bearer", secret: testToken, change: func(a *ManagementAccount) { a.Disabled = true }},
		{name: "expired", scheme: "Bearer", secret: testToken, change: func(a *ManagementAccount) { a.ExpiresAt = now.Add(-time.Second) }},
		{name: "at expiry", scheme: "Bearer", secret: testToken, change: func(a *ManagementAccount) { a.ExpiresAt = now }},
		{name: "before expiry", scheme: "Bearer", secret: testToken, change: func(a *ManagementAccount) { a.ExpiresAt = now.Add(time.Nanosecond) }, want: true},
		{name: "unknown role", scheme: "Bearer", secret: testToken, change: func(a *ManagementAccount) { a.Role = "operator" }},
		{name: "empty scopes", scheme: "Bearer", secret: testToken, change: func(a *ManagementAccount) { a.TenantIDs = nil; a.SiteIDs = nil }},
		{name: "short token", scheme: "Bearer", secret: "short"},
		{name: "spaced token", scheme: "Bearer", secret: testToken + " "},
		{name: "oversized password", scheme: "Basic", user: a.Username, secret: strings.Repeat("p", 73)},
		{name: "unsupported scheme", scheme: "Digest", secret: testToken},
	} {
		t.Run(tc.name, func(t *testing.T) {
			account := a
			if tc.change != nil {
				tc.change(&account)
			}
			r := httptest.NewRequest(http.MethodGet, "/api/v1/sites", nil)
			if tc.scheme == "Basic" {
				r.SetBasicAuth(tc.user, tc.secret)
			} else {
				r.Header.Set("Authorization", tc.scheme+" "+tc.secret)
			}
			p, ok := Authenticate([]ManagementAccount{account}, r, now)
			if ok != tc.want {
				t.Fatalf("authenticated=%v want=%v", ok, tc.want)
			}
			if ok && (p.ID != a.ID || p.User != a.Username || p.Role != a.Role) {
				t.Fatalf("wrong principal: %+v", p)
			}
		})
	}
}

func TestAuthenticateBcryptVariantsAndHashValidation(t *testing.T) {
	a := testAccount(t)
	for _, version := range []string{"$2a$", "$2b$", "$2y$"} {
		a.PasswordHash = version + a.PasswordHash[4:]
		if err := ValidatePasswordHash(a.PasswordHash); err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("GET", "/", nil)
		r.SetBasicAuth(a.Username, testPassword)
		if _, ok := Authenticate([]ManagementAccount{a}, r, time.Now()); !ok {
			t.Fatalf("version %s failed", version)
		}
	}
	for _, bad := range []string{"", testPassword, "$2x$" + a.PasswordHash[4:], a.PasswordHash[:4] + "09" + a.PasswordHash[6:], a.PasswordHash[:4] + "16" + a.PasswordHash[6:], a.PasswordHash[:4] + "31" + a.PasswordHash[6:], a.PasswordHash[:6] + "!" + a.PasswordHash[7:], a.PasswordHash[:7] + "!" + a.PasswordHash[8:], a.PasswordHash[:59] + "!", a.PasswordHash + "x"} {
		if ValidatePasswordHash(bad) == nil {
			t.Errorf("invalid hash accepted: %q", bad)
		}
	}
	if err := ValidatePasswordHash(a.PasswordHash[:4] + "15" + a.PasswordHash[6:]); err != nil {
		t.Fatalf("cost15 syntax rejected: %v", err)
	}
}

func TestDummyPasswordHashUsesFixedMinimumCost(t *testing.T) {
	if err := ValidatePasswordHash(dummyPasswordHash); err != nil {
		t.Fatalf("invalid dummy bcrypt hash: %v", err)
	}
	cost, err := bcrypt.Cost([]byte(dummyPasswordHash))
	if err != nil || cost != MinPasswordCost {
		t.Fatalf("dummy cost=%d, err=%v; want %d", cost, err, MinPasswordCost)
	}
	if err := bcrypt.CompareHashAndPassword([]byte(dummyPasswordHash), []byte(testPassword)); err != bcrypt.ErrMismatchedHashAndPassword {
		t.Fatalf("dummy comparison did not run as valid bcrypt: %v", err)
	}
}

func TestAuthenticateFailClosedAndScopeIsolation(t *testing.T) {
	a := testAccount(t)
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Authorization", "Bearer "+testToken)
	if _, ok := Authenticate([]ManagementAccount{a, a}, r, time.Now()); ok {
		t.Fatal("ambiguous bearer identity accepted")
	}
	r.SetBasicAuth(a.Username, testPassword)
	if _, ok := Authenticate([]ManagementAccount{a, a}, r, time.Now()); ok {
		t.Fatal("ambiguous basic identity accepted")
	}
	r.Header.Add("Authorization", "Bearer "+testToken)
	if _, ok := Authenticate([]ManagementAccount{a}, r, time.Now()); ok {
		t.Fatal("multiple authorization headers accepted")
	}
	if _, ok := Authenticate([]ManagementAccount{a}, nil, time.Now()); ok {
		t.Fatal("nil request accepted")
	}
	r.Header.Set("Authorization", "Bearer "+testToken)
	p, ok := Authenticate([]ManagementAccount{a}, r, time.Now())
	if !ok {
		t.Fatal("valid bearer rejected")
	}
	p.TenantIDs[0] = "other"
	p.SiteIDs[0] = "other"
	if a.TenantIDs[0] != "tenant-a" || a.SiteIDs[0] != "site-a" {
		t.Fatal("principal shares mutable account scopes")
	}
}

func TestAuthenticateSelectsUsernameBeforeBcrypt(t *testing.T) {
	a := testAccount(t)
	accounts := make([]ManagementAccount, MaxAccounts)
	for i := range accounts {
		accounts[i] = a
		accounts[i].Username = fmt.Sprintf("user-%d", i)
		accounts[i].PasswordHash = a.PasswordHash[:4] + "15" + a.PasswordHash[6:]
	}
	accounts[len(accounts)-1] = a
	r := httptest.NewRequest("GET", "/", nil)
	r.SetBasicAuth(a.Username, testPassword)
	if _, ok := Authenticate(accounts, r, time.Now()); !ok {
		t.Fatal("last username not authenticated")
	}
	accounts = append(accounts, a)
	if _, ok := Authenticate(accounts, r, time.Now()); ok {
		t.Fatal("oversized account collection accepted")
	}
}

func TestCanSiteIsExplicitUnionAndDefaultDeny(t *testing.T) {
	p := Principal{ID: "reader", Role: RoleAnalyst, TenantIDs: []string{"tenant-a"}, SiteIDs: []string{"site-b"}}
	for _, tc := range []struct {
		site, tenant string
		want         bool
	}{{"site-a", "tenant-a", true}, {"site-b", "tenant-b", true}, {"site-c", "tenant-b", false}, {"", "tenant-a", false}, {"site-c", "", false}} {
		if got := p.CanSite(tc.site, tc.tenant); got != tc.want {
			t.Errorf("CanSite(%q,%q)=%v", tc.site, tc.tenant, got)
		}
		if p.CanAccessSite(tc.site, tc.tenant) != tc.want {
			t.Fatal("alias differs")
		}
	}
	if (Principal{}).CanSite("site", "tenant") {
		t.Fatal("zero principal allowed")
	}
	p.TenantIDs = []string{DefaultTenantID}
	p.SiteIDs = nil
	if !p.CanSite("legacy", "") {
		t.Fatal("legacy default tenant not supported")
	}
	p.Role = "admin"
	if p.CanSite("legacy", "") {
		t.Fatal("unknown role granted access")
	}
}

func TestConcurrentBearerAuthentication(t *testing.T) {
	a := testAccount(t)
	accounts := []ManagementAccount{a}
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Authorization", "Bearer "+testToken)
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				p, ok := Authenticate(accounts, r, time.Now())
				if !ok || !p.CanSite("site-a", "tenant-a") {
					t.Error("concurrent authentication failed")
				}
				if len(p.TenantIDs) > 0 {
					p.TenantIDs[0] = "local-copy"
				}
			}
		}()
	}
	wg.Wait()
}

func TestAuthenticateMilitaryEnvelope(t *testing.T) {
	t.Setenv("FBIWAF_MASTER_KEY", strings.Repeat("5a", 32))
	if err := pwcrypto.Init(""); err != nil {
		t.Fatal(err)
	}
	longPass := "Military-SubAccount-Passphrase-" + strings.Repeat("Z9!", 30) // >72 bytes
	env, err := pwcrypto.Seal(longPass, pwcrypto.TestFastParams())
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidatePasswordHash(env); err != nil {
		t.Fatalf("ValidatePasswordHash rejected military envelope: %v", err)
	}
	acc := ManagementAccount{
		ID:           "mil-auditor",
		Username:     "mil_auditor",
		PasswordHash: env,
		Role:         RoleAuditor,
		TenantIDs:    []string{"default"},
	}
	now := time.Now().UTC()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/sites", nil)
	req.SetBasicAuth("mil_auditor", longPass)
	if p, ok := Authenticate([]ManagementAccount{acc}, req, now); !ok || p.ID != "mil-auditor" {
		t.Fatalf("military envelope auth failed: ok=%v p=%+v", ok, p)
	}
	bad := httptest.NewRequest(http.MethodGet, "/api/v1/sites", nil)
	bad.SetBasicAuth("mil_auditor", longPass+"wrong")
	if _, ok := Authenticate([]ManagementAccount{acc}, bad, now); ok {
		t.Fatalf("military envelope accepted wrong password")
	}
}
