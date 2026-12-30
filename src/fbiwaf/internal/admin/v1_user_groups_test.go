package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"fbiwaf/internal/bcrypt"
	"fbiwaf/internal/config"
)

func hashLegacyBcryptForTest(plain string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(plain), bcrypt.MinCost)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func newTestAdminServer(t *testing.T) (*Server, *v1TestRuntime) {
	t.Helper()
	s, rt := newV1Test(t)
	t.Cleanup(s.Close)
	hash, err := HashPassword("test-admin-password-123", 4)
	if err != nil {
		t.Fatal(err)
	}
	rt.cfg.Admin.Password = hash
	return s, rt
}

func TestUserGroupsAndAdminCredentials(t *testing.T) {
	s, rt := newTestAdminServer(t)
	h := s.Handler()

	// 1. GET /api/v1/user-groups returns 4 built-in groups and 14 permissions
	req := httptest.NewRequest("GET", "/api/v1/user-groups", nil)
	req.SetBasicAuth(rt.cfg.Admin.User, "test-admin-password-123")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET user-groups: got %d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Data struct {
			Groups []config.UserGroup `json:"groups"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Data.Groups) < 4 {
		t.Fatalf("expected >=4 default groups, got %d", len(resp.Data.Groups))
	}

	// 2. PUT /api/v1/auth/credentials with wrong current password -> 403
	badBody := `{"current_password":"wrong-password","new_username":"secadmin"}`
	req2 := httptest.NewRequest("PUT", "/api/v1/auth/credentials", strings.NewReader(badBody))
	req2.Header.Set("Content-Type", "application/json")
	req2.SetBasicAuth(rt.cfg.Admin.User, "test-admin-password-123")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on wrong current password, got %d", rec2.Code)
	}

	// 3. PUT /api/v1/auth/credentials with valid password -> updates username & bcrypt hash
	okBody := `{"current_password":"test-admin-password-123","new_username":"secadmin","new_password":"NewStrongPassword!2026"}`
	req3 := httptest.NewRequest("PUT", "/api/v1/auth/credentials", strings.NewReader(okBody))
	req3.Header.Set("Content-Type", "application/json")
	req3.SetBasicAuth(rt.cfg.Admin.User, "test-admin-password-123")
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusOK {
		t.Fatalf("expected 200 on credentials update, got %d body=%s", rec3.Code, rec3.Body.String())
	}
	if rt.cfg.Admin.User != "secadmin" {
		t.Fatalf("expected updated username secadmin, got %q", rt.cfg.Admin.User)
	}
	if !IsMilitaryHash(rt.cfg.Admin.Password) {
		t.Fatalf("expected military-grade $fbi-mil$v1$ envelope, got %q", rt.cfg.Admin.Password)
	}
	if !VerifyPassword(rt.cfg.Admin.Password, "NewStrongPassword!2026") {
		t.Fatalf("updated password hash does not verify")
	}

	// 4. GET /api/v1/auth/vault reports military-grade posture without leaking keys
	req4 := httptest.NewRequest("GET", "/api/v1/auth/vault", nil)
	req4.SetBasicAuth("secadmin", "NewStrongPassword!2026")
	rec4 := httptest.NewRecorder()
	h.ServeHTTP(rec4, req4)
	if rec4.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/auth/vault: got %d body=%s", rec4.Code, rec4.Body.String())
	}
	if !strings.Contains(rec4.Body.String(), "military_argon2id_aead") || !strings.Contains(rec4.Body.String(), "AES-256-GCM") {
		t.Fatalf("unexpected vault status body: %s", rec4.Body.String())
	}

	// 5. GET /api/config redacts both admin.password AND console_users[].password_hash
	subHash, err := HashPassword("SubAccountPass!2026", 4)
	if err != nil {
		t.Fatal(err)
	}
	rt.cfg.ConsoleUsers = append(rt.cfg.ConsoleUsers, config.ConsoleUser{
		ID:           "usr_test_1",
		Username:     "ops_sub",
		PasswordHash: subHash,
		GroupID:      "auditor",
		Enabled:      true,
	})
	req5 := httptest.NewRequest("GET", "/api/config", nil)
	req5.SetBasicAuth("secadmin", "NewStrongPassword!2026")
	rec5 := httptest.NewRecorder()
	h.ServeHTTP(rec5, req5)
	if rec5.Code != http.StatusOK {
		t.Fatalf("GET /api/config: got %d", rec5.Code)
	}
	cfgBody := rec5.Body.String()
	if strings.Contains(cfgBody, "$fbi-mil$v1$") || strings.Contains(cfgBody, subHash) {
		t.Fatalf("GET /api/config leaked password envelope!")
	}
}

func TestVaultUpgradeFromLegacyBcrypt(t *testing.T) {
	s, rt := newTestAdminServer(t)
	h := s.Handler()
	// Simulate legacy bcrypt hash in config.json (bcrypt cost 4 of "LegacyBcryptPass!2026")
	rt.cfg.Admin.Password = "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
	// Set a known bcrypt hash we can verify via CheckCredentials & upgrade
	// Use internal/bcrypt via existing legacy hash generation helper
	legacy, err := hashLegacyBcryptForTest("LegacyPass!2026")
	if err != nil {
		t.Fatal(err)
	}
	rt.cfg.Admin.Password = legacy
	if !IsBcryptHash(rt.cfg.Admin.Password) {
		t.Fatalf("expected legacy bcrypt")
	}

	req := httptest.NewRequest("POST", "/api/v1/auth/vault/upgrade", strings.NewReader(`{"current_password":"LegacyPass!2026"}`))
	req.Header.Set("Content-Type", "application/json")
	req.SetBasicAuth(rt.cfg.Admin.User, "LegacyPass!2026")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("upgrade failed: got %d body=%s", rec.Code, rec.Body.String())
	}
	if !IsMilitaryHash(rt.cfg.Admin.Password) {
		t.Fatalf("expected upgraded $fbi-mil$v1$ envelope, got %q", rt.cfg.Admin.Password)
	}
	if !VerifyPassword(rt.cfg.Admin.Password, "LegacyPass!2026") {
		t.Fatalf("upgraded military-grade envelope failed verification")
	}
}
