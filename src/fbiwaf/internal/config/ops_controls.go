package config

import (
	"fmt"
	"strings"
	"time"
)

// 17A.6 Maintenance Mode, 17C.14 Syslog & Notification Policy, 17C.15 Data Retention.
const (
	MaxMaintenanceTTLHours   = 24
	MinAccessLogRetainDays   = 180  // Cybersecurity Law >= 6 months (25.4)
	MinAuditLogRetainDays    = 1095 // 3 years, non-reducible (17C.15.2)
	DefaultEvidenceRawDays   = 90
	DefaultDiskWarnPct       = 80
	DefaultDiskEmergencyPct  = 90
)

// MaintenanceConfig defines a bounded, mandatory-TTL site maintenance window (17A.6).
// Permanent maintenance mode is strictly forbidden.
type MaintenanceConfig struct {
	Enabled   bool   `json:"enabled"`
	Mode      string `json:"mode,omitempty"`       // observe|bypass
	ExpiresAt string `json:"expires_at,omitempty"` // RFC3339, required when enabled, <= 24h
	Reason    string `json:"reason,omitempty"`
	Operator  string `json:"operator,omitempty"`
}

// SyslogConfig configures 17C.14.3 RFC5424 Syslog forwarding (strictly NO Body fields).
type SyslogConfig struct {
	Enabled  bool   `json:"enabled"`
	Network  string `json:"network,omitempty"` // udp|tcp
	Address  string `json:"address,omitempty"` // host:port
	Format   string `json:"format,omitempty"`  // cef|json
	Facility int    `json:"facility,omitempty"`
	Tag      string `json:"tag,omitempty"`
}

// DataRetentionConfig configures 17C.15.2 / 25.4 data cleanup policies.
type DataRetentionConfig struct {
	AccessLogDays    int `json:"access_log_days,omitempty"`
	AlertDays        int `json:"alert_days,omitempty"`
	EvidenceRawDays  int `json:"evidence_raw_days,omitempty"`
	AuditLogDays     int `json:"audit_log_days,omitempty"` // >= 1095, read-only floor
	DiskWarnPct      int `json:"disk_warn_pct,omitempty"`
	DiskEmergencyPct int `json:"disk_emergency_pct,omitempty"`
}

// NotifyRule configures one of the 8 notification event types (17C.14.2).
type NotifyRule struct {
	EventType   string   `json:"event_type"` // attack|rate_limit|challenge|acl|waiting_room|site_auth|tamper|system
	Enabled     bool     `json:"enabled"`
	IntervalMin int      `json:"interval_min"` // 0=immediate, 10, 60, 120
	SiteIDs     []string `json:"site_ids,omitempty"`
}

// NotifyChannelsConfig configures multi-channel alert delivery (Feishu, DingTalk, WeCom, Proxy).
type NotifyChannelsConfig struct {
	Enabled         bool         `json:"enabled"`
	FeishuWebhook   string       `json:"feishu_webhook,omitempty"`
	DingTalkWebhook string       `json:"dingtalk_webhook,omitempty"`
	WeComWebhook    string       `json:"wecom_webhook,omitempty"`
	ProxyURL        string       `json:"proxy_url,omitempty"`
	Rules           []NotifyRule `json:"rules,omitempty"`
}

// DefaultNotifyRules returns the 8 standard alert notification event types.
func DefaultNotifyRules() []NotifyRule {
	return []NotifyRule{
		{EventType: "attack", Enabled: true, IntervalMin: 10},
		{EventType: "rate_limit", Enabled: true, IntervalMin: 10},
		{EventType: "challenge", Enabled: false, IntervalMin: 60},
		{EventType: "acl", Enabled: true, IntervalMin: 10},
		{EventType: "waiting_room", Enabled: false, IntervalMin: 60},
		{EventType: "site_auth", Enabled: true, IntervalMin: 0},
		{EventType: "tamper", Enabled: true, IntervalMin: 0},
		{EventType: "system", Enabled: true, IntervalMin: 0},
	}
}

// EffectiveDataRetention returns retention settings with compliance floors enforced.
func EffectiveDataRetention(in *DataRetentionConfig) DataRetentionConfig {
	out := DataRetentionConfig{
		AccessLogDays:    MinAccessLogRetainDays,
		AlertDays:        180,
		EvidenceRawDays:  DefaultEvidenceRawDays,
		AuditLogDays:     MinAuditLogRetainDays,
		DiskWarnPct:      DefaultDiskWarnPct,
		DiskEmergencyPct: DefaultDiskEmergencyPct,
	}
	if in == nil {
		return out
	}
	if in.AccessLogDays >= MinAccessLogRetainDays {
		out.AccessLogDays = in.AccessLogDays
	}
	if in.AlertDays > 0 {
		out.AlertDays = in.AlertDays
	}
	if in.EvidenceRawDays > 0 {
		out.EvidenceRawDays = in.EvidenceRawDays
	}
	if in.AuditLogDays >= MinAuditLogRetainDays {
		out.AuditLogDays = in.AuditLogDays
	}
	if in.DiskWarnPct > 0 {
		out.DiskWarnPct = in.DiskWarnPct
	}
	if in.DiskEmergencyPct > 0 {
		out.DiskEmergencyPct = in.DiskEmergencyPct
	}
	return out
}

// ValidateMaintenance validates 17A.6 mandatory TTL and mode constraints.
func ValidateMaintenance(m *MaintenanceConfig) error {
	if m == nil || !m.Enabled {
		return nil
	}
	mode := strings.ToLower(strings.TrimSpace(m.Mode))
	if mode == "" {
		mode = "observe"
	}
	if mode != "observe" && mode != "bypass" {
		return fmt.Errorf("maintenance.mode %q must be observe or bypass", m.Mode)
	}
	if strings.TrimSpace(m.ExpiresAt) == "" {
		return fmt.Errorf("maintenance.expires_at is required (permanent maintenance mode is forbidden)")
	}
	exp, err := time.Parse(time.RFC3339, strings.TrimSpace(m.ExpiresAt))
	if err != nil {
		return fmt.Errorf("maintenance.expires_at must be RFC3339: %w", err)
	}
	if exp.After(time.Now().Add(MaxMaintenanceTTLHours*time.Hour + time.Minute)) {
		return fmt.Errorf("maintenance.expires_at exceeds max TTL of %d hours", MaxMaintenanceTTLHours)
	}
	return nil
}

// ValidateSyslog validates SyslogConfig.
func ValidateSyslog(s *SyslogConfig) error {
	if s == nil || !s.Enabled {
		return nil
	}
	netw := strings.ToLower(strings.TrimSpace(s.Network))
	if netw == "" {
		netw = "udp"
	}
	if netw != "udp" && netw != "tcp" {
		return fmt.Errorf("syslog.network %q must be udp or tcp", s.Network)
	}
	if strings.TrimSpace(s.Address) == "" || !strings.Contains(s.Address, ":") {
		return fmt.Errorf("syslog.address must be host:port")
	}
	format := strings.ToLower(strings.TrimSpace(s.Format))
	if format != "" && format != "cef" && format != "json" {
		return fmt.Errorf("syslog.format %q must be cef or json", s.Format)
	}
	return nil
}

// ValidateDataRetention enforces legal compliance floors (17C.15.2 / 25.4).
func ValidateDataRetention(r *DataRetentionConfig) error {
	if r == nil {
		return nil
	}
	if r.AccessLogDays != 0 && r.AccessLogDays < MinAccessLogRetainDays {
		return fmt.Errorf("data_retention.access_log_days must be >= %d (6 months legal floor)", MinAccessLogRetainDays)
	}
	if r.AuditLogDays != 0 && r.AuditLogDays < MinAuditLogRetainDays {
		return fmt.Errorf("data_retention.audit_log_days must be >= %d (3 years audit floor)", MinAuditLogRetainDays)
	}
	if r.DiskWarnPct != 0 && (r.DiskWarnPct < 50 || r.DiskWarnPct > 95) {
		return fmt.Errorf("data_retention.disk_warn_pct must be between 50 and 95")
	}
	if r.DiskEmergencyPct != 0 && (r.DiskEmergencyPct < 60 || r.DiskEmergencyPct > 99) {
		return fmt.Errorf("data_retention.disk_emergency_pct must be between 60 and 99")
	}
	return nil
}
