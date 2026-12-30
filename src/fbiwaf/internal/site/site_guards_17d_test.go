package site

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"fbiwaf/internal/config"
)

func TestNoExecAndStaticGuards(t *testing.T) {
	g := config.DefaultSiteGuardsConfig()
	g.DeniedURLs = []string{"/phpmyadmin"}
	g.URLKeywords = []string{"eval_shell"}

	req1 := httptest.NewRequest("GET", "http://example.com/cache/shell.php", nil)
	if hit := CheckNoExecGuard(req1, &g); hit == nil || hit.RuleID != "guard/noexec_prefix" {
		t.Fatalf("expected noexec hit on /cache/shell.php, got %+v", hit)
	}

	req2 := httptest.NewRequest("GET", "http://example.com/backup.sql", nil)
	if hit := CheckStaticGuards(req2, &g); hit == nil || hit.RuleID != "guard/denied_ext" {
		t.Fatalf("expected denied_ext hit on /backup.sql, got %+v", hit)
	}

	req3 := httptest.NewRequest("GET", "http://example.com/phpmyadmin/index.php", nil)
	if hit := CheckStaticGuards(req3, &g); hit == nil || hit.RuleID != "guard/denied_url" {
		t.Fatalf("expected denied_url hit, got %+v", hit)
	}

	req4 := httptest.NewRequest("GET", "http://example.com/api?x=eval_shell", nil)
	if hit := CheckStaticGuards(req4, &g); hit == nil || hit.RuleID != "guard/url_keyword" {
		t.Fatalf("expected url_keyword hit, got %+v", hit)
	}
}

func TestHWModeAndResponseRedaction(t *testing.T) {
	g := config.DefaultSiteGuardsConfig()
	g.RedactPII = true
	g.SensitiveWords = []string{"机密代号"}
	g.HWMode = config.HWReadOnlyConfig{
		Enabled:   true,
		ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
	}
	if !IsHWReadOnlyActive(&g, time.Now()) {
		t.Fatalf("expected HW mode active")
	}

	raw := []byte(`{"phone":"13812345678","msg":"这是机密代号测试"}`)
	out, changed := FilterAndRedactResponse(raw, "application/json", &g)
	if !changed {
		t.Fatalf("expected response body redacted")
	}
	s := string(out)
	if strings.Contains(s, "13812345678") || !strings.Contains(s, "138****5678") {
		t.Fatalf("expected phone masked, got %s", s)
	}
	if strings.Contains(s, "机密代号") || !strings.Contains(s, "***") {
		t.Fatalf("expected sensitive word replaced, got %s", s)
	}
}
