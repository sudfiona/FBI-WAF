package siteauth

import (
	"testing"
	"time"

	"fbiwaf/internal/bcrypt"
	"fbiwaf/internal/config"
)

func TestSiteAuthLockoutSSOAndApproval(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("StrongPass!123"), 4)
	if err != nil {
		t.Fatalf("bcrypt: %v", err)
	}
	cfg := config.SiteAuthConfig{
		Enabled:         true,
		Mode:            "conditional",
		PathPrefixes:    []string{"/private"},
		UseUnifiedSSO:   true,
		MaxFailAttempts: 2,
		LockoutSec:      300,
		Users: []config.SiteAuthUser{
			{Username: "alice", PasswordHash: string(hash)},
		},
	}
	if err := config.ValidateSiteAuth(&cfg); err != nil {
		t.Fatalf("ValidateSiteAuth: %v", err)
	}
	if !NeedsAuth(cfg, "/private/doc") || NeedsAuth(cfg, "/public") {
		t.Fatalf("conditional NeedsAuth mismatch")
	}

	mgr := NewManager([]byte("super-secret-key-for-siteauth-test"))
	t0 := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

	// 2 failed attempts trigger lockout
	ok, locked, _ := mgr.Authenticate("s1", "198.51.100.1", "alice", "wrong1", cfg, t0)
	if ok || locked {
		t.Fatalf("attempt 1 expected fail not locked, got ok=%v locked=%v", ok, locked)
	}
	ok, locked, _ = mgr.Authenticate("s1", "198.51.100.1", "alice", "wrong2", cfg, t0.Add(time.Second))
	if ok || !locked {
		t.Fatalf("attempt 2 expected locked, got ok=%v locked=%v", ok, locked)
	}
	// Even right password is locked during lockout window
	ok, locked, _ = mgr.Authenticate("s1", "198.51.100.1", "alice", "StrongPass!123", cfg, t0.Add(10*time.Second))
	if ok || !locked {
		t.Fatalf("expected still locked during lockout window")
	}
	// After lockout expires, right password succeeds
	ok, locked, _ = mgr.Authenticate("s1", "198.51.100.1", "alice", "StrongPass!123", cfg, t0.Add(305*time.Second))
	if !ok || locked {
		t.Fatalf("expected auth success after lockout expiry")
	}

	// Unified SSO cookie works across sites when allowSSO=true
	ssoTok := mgr.IssueSession("sso", "alice", time.Hour, t0)
	if user, valid := mgr.VerifySession(ssoTok, "site-B", true, t0.Add(10*time.Minute)); !valid || user != "alice" {
		t.Fatalf("expected SSO token valid on site-B, got user=%q valid=%v", user, valid)
	}
	if _, valid := mgr.VerifySession(ssoTok, "site-B", false, t0.Add(10*time.Minute)); valid {
		t.Fatalf("expected SSO token rejected when allowSSO=false")
	}

	// Approval workflow
	ap := mgr.SubmitApprovalRequest("s1", "bob", "Need dashboard access", "198.51.100.9", t0)
	dec, found := mgr.DecideApproval(ap.ID, true, "ok", t0.Add(time.Minute))
	if !found || dec.Status != "approved" {
		t.Fatalf("expected approval accepted, got %+v found=%v", dec, found)
	}
}
