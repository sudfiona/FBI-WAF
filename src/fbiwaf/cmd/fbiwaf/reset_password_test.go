package main

import (
	"path/filepath"
	"testing"

	"fbiwaf/internal/admin"
	"fbiwaf/internal/config"
)

func TestResetAdminPassword(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")

	cfg := config.Default()
	cfg.Sites = []config.Site{{ID: "demo", Name: "Demo", Domains: []string{"demo.local"}, Upstream: "http://127.0.0.1:8080", Mode: config.ModeBlock}}
	cfg.Admin.User = "admin"
	oldHash, err := admin.HashPassword("OldPassword!2025", 4)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Admin.Password = oldHash
	sec, err := config.GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Admin.Secret = sec
	if err := config.Save(cfg, cfgPath); err != nil {
		t.Fatal(err)
	}

	// 1) Auto-generated random password keeping existing username
	user1, pass1, err := resetAdminPassword(cfgPath, "", "", 4)
	if err != nil {
		t.Fatalf("auto reset failed: %v", err)
	}
	if user1 != "admin" || len(pass1) != 16 {
		t.Fatalf("unexpected result: user=%q passLen=%d", user1, len(pass1))
	}
	loaded1, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !admin.VerifyPassword(loaded1.Admin.Password, pass1) {
		t.Fatalf("saved hash does not verify generated password")
	}

	// 2) Custom username + custom password
	user2, pass2, err := resetAdminPassword(cfgPath, "secops", "NewSuperPass!2026", 4)
	if err != nil {
		t.Fatalf("custom reset failed: %v", err)
	}
	if user2 != "secops" || pass2 != "NewSuperPass!2026" {
		t.Fatalf("unexpected custom result: user=%q", user2)
	}
	loaded2, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded2.Admin.User != "secops" || !admin.VerifyPassword(loaded2.Admin.Password, "NewSuperPass!2026") {
		t.Fatalf("saved config did not persist custom credentials")
	}

	// 3) Reject short password
	if _, _, err := resetAdminPassword(cfgPath, "", "short", 4); err == nil {
		t.Fatalf("expected error for short password")
	}
}
