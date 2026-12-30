package site

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestOriginCloakingHMACSignAndVerify(t *testing.T) {
	now := time.Date(2026, 12, 27, 9, 30, 0, 0, time.UTC)
	secret := "origin-cloak-shared-secret-32bytes"

	req := httptest.NewRequest(http.MethodPost, "http://origin.internal/api/checkout", nil)
	SignOriginRequest(req, "shop", secret, now)

	if !VerifyOriginSignature(req, "shop", secret, now.Add(10*time.Second), 60*time.Second) {
		t.Fatal("expected valid origin signature within skew window")
	}
	if VerifyOriginSignature(req, "shop", secret, now.Add(120*time.Second), 60*time.Second) {
		t.Fatal("expired origin signature must be rejected")
	}
	if VerifyOriginSignature(req, "other-site", secret, now, 60*time.Second) {
		t.Fatal("cross-site origin signature must be rejected")
	}
	req.URL.Path = "/api/tampered"
	if VerifyOriginSignature(req, "shop", secret, now, 60*time.Second) {
		t.Fatal("path-tampered origin signature must be rejected")
	}
}
