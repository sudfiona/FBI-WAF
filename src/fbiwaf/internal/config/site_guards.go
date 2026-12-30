package config

import (
	"fmt"
	"strings"
	"time"
)

// HWReadOnlyConfig represents the time-bounded read-only drill mode ("护网模式").
type HWReadOnlyConfig struct {
	Enabled   bool   `json:"enabled"`
	ExpiresAt string `json:"expires_at,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

// Active returns true if read-only drill mode is enabled and not expired.
func (h HWReadOnlyConfig) Active(now time.Time) bool {
	if !h.Enabled {
		return false
	}
	if strings.TrimSpace(h.ExpiresAt) == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339, h.ExpiresAt)
	if err != nil {
		return false
	}
	return now.Before(t)
}

// SiteGuardsConfig consolidates per-site quick defense toggles, 6 static path/upload
// guard tables, sensitive word/PII response redaction, and read-only drill mode.
type SiteGuardsConfig struct {
	// 9 Quick Switches
	DenyOversea     bool `json:"deny_oversea,omitempty"`
	DenyDomestic    bool `json:"deny_domestic,omitempty"`
	FakeSpiderCheck bool `json:"fake_spider_check,omitempty"`
	BehindCDN       bool `json:"behind_cdn,omitempty"`
	DenyIDC         bool `json:"deny_idc,omitempty"`
	SmartCC         bool `json:"smart_cc,omitempty"`
	CCDefense       bool `json:"cc_defense,omitempty"`
	CrawlerDefense  bool `json:"crawler_defense,omitempty"`
	WaitingRoomOn   bool `json:"waiting_room_on,omitempty"`

	// 6 Per-Site Restriction Tables
	NoExecPrefixes   []string            `json:"noexec_prefixes,omitempty"`    // e.g. /cache/, /config/ (cannot be bypassed by whitelist)
	DeniedURLs       []string            `json:"denied_urls,omitempty"`        // blocked URL prefixes
	DeniedExtensions []string            `json:"denied_extensions,omitempty"`  // e.g. sql, bak, swp
	DeniedUploadExts []string            `json:"denied_upload_exts,omitempty"` // e.g. php, jsp, asp
	RequiredParams   map[string][]string `json:"required_params,omitempty"`    // path prefix -> required query/form param names
	URLFilterExempt  []string            `json:"url_filter_exempt,omitempty"`  // rich-text whitelist path prefixes

	// Read-only drill mode ("护网模式")
	HWMode HWReadOnlyConfig `json:"hw_mode,omitempty"`

	// Content filtering & response PII redaction
	SensitiveWords  []string `json:"sensitive_words,omitempty"`  // replaced with *** in response body
	URLKeywords     []string `json:"url_keywords,omitempty"`     // blocked if present in request URL
	ForbiddenWords  []string `json:"forbidden_words,omitempty"`  // blocked if present in query/body
	RedactPII       bool     `json:"redact_pii,omitempty"`       // mask phone/ID card/bank card/private keys in response
	BlockStatusCode int      `json:"block_status_code,omitempty"` // 403|404|444|503|200
}

// DefaultSiteGuardsConfig returns safe baseline defaults for a site.
func DefaultSiteGuardsConfig() SiteGuardsConfig {
	return SiteGuardsConfig{
		NoExecPrefixes:   []string{"/cache/", "/config/", "/runtime/", "/application/", "/temp/", "/logs/", "/log/"},
		DeniedExtensions: []string{"sql", "bak", "swp", "env"},
		DeniedUploadExts: []string{"php", "phtml", "jsp", "jspx", "asp", "aspx", "sh"},
		BlockStatusCode:  403,
	}
}

// Validate checks SiteGuardsConfig fields.
func (g *SiteGuardsConfig) Validate() error {
	if g == nil {
		return nil
	}
	if g.BlockStatusCode != 0 {
		switch g.BlockStatusCode {
		case 200, 403, 404, 444, 503:
		default:
			return fmt.Errorf("unsupported block_status_code %d (allowed: 200, 403, 404, 444, 503)", g.BlockStatusCode)
		}
	}
	if g.HWMode.Enabled && strings.TrimSpace(g.HWMode.ExpiresAt) != "" {
		if _, err := time.Parse(time.RFC3339, g.HWMode.ExpiresAt); err != nil {
			return fmt.Errorf("invalid hw_mode.expires_at: %w", err)
		}
	}
	return nil
}

// SecLangException represents a time-bounded rule exclusion (by ID, tag, or target).
type SecLangException struct {
	ID        string `json:"id"`
	RuleID    string `json:"rule_id,omitempty"`
	Tag       string `json:"tag,omitempty"`
	Target    string `json:"target,omitempty"` // e.g. ARGS:content
	SiteID    string `json:"site_id,omitempty"`
	Reason    string `json:"reason"`
	ExpiresAt string `json:"expires_at"` // RFC3339 mandatory TTL
	CreatedAt string `json:"created_at,omitempty"`
}

// SecLangConfig stores Paranoia Level (1-4) and time-bounded exclusions.
type SecLangConfig struct {
	ParanoiaLevel int                `json:"paranoia_level,omitempty"` // 1..4
	Exceptions    []SecLangException `json:"exceptions,omitempty"`
}
