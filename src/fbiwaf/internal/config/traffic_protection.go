package config

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// WaitingRoomConfig configures the 17C.2 concurrent-session Waiting Room.
// A nil pointer or Enabled=false keeps the feature inactive and preserves legacy behavior.
type WaitingRoomConfig struct {
	Enabled              bool     `json:"enabled"`
	MaxActiveSessions    int      `json:"max_active_sessions,omitempty"`
	ActiveTimeoutSec     int      `json:"active_timeout_sec,omitempty"`
	AdmitRatePerSec      int      `json:"admit_rate_per_sec,omitempty"`
	MaxQueueSize         int      `json:"max_queue_size,omitempty"`
	MaxWaitSec           int      `json:"max_wait_sec,omitempty"`
	PerIPMaxSessions     int      `json:"per_ip_max_sessions,omitempty"`
	QueuePollIntervalSec int      `json:"queue_poll_interval_sec,omitempty"`
	SessionCookieName    string   `json:"session_cookie_name,omitempty"`
	ScopePaths           []string `json:"scope_paths,omitempty"`
	ExemptPaths          []string `json:"exempt_paths,omitempty"`
	ExemptIPs            []string `json:"exempt_ips,omitempty"`
	BypassVerifiedBots   bool     `json:"bypass_verified_bots,omitempty"`
	ObserveOnly          bool     `json:"observe_only,omitempty"`
	BindUA               bool     `json:"bind_ua,omitempty"`
	TemplateID           string   `json:"template_id,omitempty"`
	NotifyOnTrigger      bool     `json:"notify_on_trigger,omitempty"`
}

// EffectiveWaitingRoom returns a copy with 17C.2.2 defaults filled in.
func EffectiveWaitingRoom(in *WaitingRoomConfig) WaitingRoomConfig {
	var c WaitingRoomConfig
	if in != nil {
		c = *in
		c.ScopePaths = append([]string(nil), in.ScopePaths...)
		c.ExemptPaths = append([]string(nil), in.ExemptPaths...)
		c.ExemptIPs = append([]string(nil), in.ExemptIPs...)
	}
	if c.MaxActiveSessions <= 0 {
		c.MaxActiveSessions = 100
	}
	if c.ActiveTimeoutSec <= 0 {
		c.ActiveTimeoutSec = 180
	}
	if c.MaxQueueSize <= 0 {
		q := c.MaxActiveSessions * 10
		if q > 100000 {
			q = 100000
		}
		c.MaxQueueSize = q
	}
	if c.MaxWaitSec <= 0 {
		c.MaxWaitSec = 600
	}
	if c.PerIPMaxSessions <= 0 {
		c.PerIPMaxSessions = 5
	}
	if c.QueuePollIntervalSec <= 0 {
		c.QueuePollIntervalSec = 3
	}
	if strings.TrimSpace(c.SessionCookieName) == "" {
		c.SessionCookieName = "fbi_wr_session"
	}
	return c
}

// ValidateWaitingRoom enforces 17C.2.2 bounds.
func ValidateWaitingRoom(in *WaitingRoomConfig) error {
	if in == nil {
		return nil
	}
	if !in.Enabled && in.MaxActiveSessions == 0 && in.ActiveTimeoutSec == 0 && in.AdmitRatePerSec == 0 &&
		in.MaxQueueSize == 0 && in.MaxWaitSec == 0 && in.PerIPMaxSessions == 0 &&
		in.QueuePollIntervalSec == 0 && in.SessionCookieName == "" &&
		len(in.ScopePaths) == 0 && len(in.ExemptPaths) == 0 && len(in.ExemptIPs) == 0 {
		return nil
	}
	if in.MaxActiveSessions < 0 || (in.MaxActiveSessions > 0 && in.MaxActiveSessions > 1000000) {
		return fmt.Errorf("waiting_room.max_active_sessions 必须在 1–1000000 之间")
	}
	if in.ActiveTimeoutSec < 0 || (in.ActiveTimeoutSec > 0 && (in.ActiveTimeoutSec < 10 || in.ActiveTimeoutSec > 3600)) {
		return fmt.Errorf("waiting_room.active_timeout_sec 必须在 10–3600 秒之间")
	}
	if in.AdmitRatePerSec < 0 || in.AdmitRatePerSec > 10000 {
		return fmt.Errorf("waiting_room.admit_rate_per_sec 必须在 0–10000 之间")
	}
	if in.MaxQueueSize < 0 || in.MaxQueueSize > 100000 {
		return fmt.Errorf("waiting_room.max_queue_size 必须在 1–100000 之间")
	}
	if in.MaxWaitSec < 0 || (in.MaxWaitSec > 0 && (in.MaxWaitSec < 30 || in.MaxWaitSec > 7200)) {
		return fmt.Errorf("waiting_room.max_wait_sec 必须在 30–7200 秒之间")
	}
	if in.PerIPMaxSessions < 0 || in.PerIPMaxSessions > 1000 {
		return fmt.Errorf("waiting_room.per_ip_max_sessions 必须在 1–1000 之间")
	}
	if in.QueuePollIntervalSec < 0 || in.QueuePollIntervalSec > 30 {
		return fmt.Errorf("waiting_room.queue_poll_interval_sec 必须在 1–30 秒之间")
	}
	if in.SessionCookieName != "" && !validCookieName(in.SessionCookieName) {
		return fmt.Errorf("waiting_room.session_cookie_name 非法: %q", in.SessionCookieName)
	}
	for _, pat := range in.ScopePaths {
		if err := validatePathPattern("waiting_room.scope_paths", pat); err != nil {
			return err
		}
	}
	for _, pat := range in.ExemptPaths {
		if err := validatePathPattern("waiting_room.exempt_paths", pat); err != nil {
			return err
		}
	}
	for _, entry := range in.ExemptIPs {
		if err := validateIPOrCIDR("waiting_room.exempt_ips", entry); err != nil {
			return err
		}
	}
	return nil
}

// RateLimitStep defines one tier of a 17C.3.5 staircase rule.
type RateLimitStep struct {
	WindowSec    int    `json:"window_sec"`
	Threshold    int    `json:"threshold"`
	Action       string `json:"action"` // challenge | block | ban | throttle | observe
	ActionTTLSec int    `json:"action_ttl_sec,omitempty"`
}

// RateLimitRule defines one 17C.3 / 17B.14 rate-limiting rule.
type RateLimitRule struct {
	ID            string          `json:"id,omitempty"`
	Name          string          `json:"name"`
	Enabled       bool            `json:"enabled"`
	Scope         string          `json:"scope,omitempty"`      // global | site | path
	PathMatch     string          `json:"path_match,omitempty"` // exact | prefix | regex
	PathPattern   string          `json:"path_pattern,omitempty"`
	Dimension     string          `json:"dimension"` // ip | session | ip+path | session+path | path | global
	WindowSec     int             `json:"window_sec"`
	Threshold     int             `json:"threshold"`
	Action        string          `json:"action"` // challenge | block | ban | throttle | observe
	ActionTTLSec  int             `json:"action_ttl_sec,omitempty"`
	Staircase     []RateLimitStep `json:"staircase,omitempty"`
	ExemptIPs     []string        `json:"exempt_ips,omitempty"`
	ObserveOnly   bool            `json:"observe_only,omitempty"`
	Priority      int             `json:"priority,omitempty"`
	SessionCookie string          `json:"session_cookie,omitempty"`
}

// RateLimitConfig holds global or per-site 17C.3 frequency-limit rules.
type RateLimitConfig struct {
	Enabled       bool            `json:"enabled"`
	ObserveOnly   bool            `json:"observe_only,omitempty"`
	IPv6PrefixLen int             `json:"ipv6_prefix_len,omitempty"` // default 64 (17.4)
	MaxBanEntries int             `json:"max_ban_entries,omitempty"` // hard cap, alert without silent eviction
	MaxBanTTLSec  int             `json:"max_ban_ttl_sec,omitempty"` // admin ceiling (4.2)
	Rules         []RateLimitRule `json:"rules,omitempty"`
}

// ValidateRateLimit enforces 17C.3.2 & 4.2 hard bounds.
func ValidateRateLimit(in *RateLimitConfig) error {
	if in == nil {
		return nil
	}
	if in.IPv6PrefixLen < 0 || (in.IPv6PrefixLen > 0 && (in.IPv6PrefixLen < 32 || in.IPv6PrefixLen > 128)) {
		return fmt.Errorf("rate_limit.ipv6_prefix_len 必须在 32–128 之间")
	}
	if in.MaxBanEntries < 0 || in.MaxBanEntries > 1000000 {
		return fmt.Errorf("rate_limit.max_ban_entries 必须在 0–1000000 之间")
	}
	if in.MaxBanTTLSec < 0 || in.MaxBanTTLSec > 86400 {
		return fmt.Errorf("rate_limit.max_ban_ttl_sec 必须在 0–86400 秒之间")
	}
	if len(in.Rules) > 256 {
		return fmt.Errorf("rate_limit.rules 最多 256 条")
	}
	seenName := map[string]bool{}
	for i, r := range in.Rules {
		at := fmt.Sprintf("rate_limit.rules[%d]", i)
		name := strings.TrimSpace(r.Name)
		if name == "" || len(name) > 64 || hasControl(name) {
			return fmt.Errorf("%s.name 必填、≤64 字符且不含控制字符", at)
		}
		if seenName[name] {
			return fmt.Errorf("%s.name %q 重复", at, name)
		}
		seenName[name] = true
		switch r.Scope {
		case "", "global", "site", "path":
		default:
			return fmt.Errorf("%s.scope 非法 %q（可选 global/site/path）", at, r.Scope)
		}
		if r.Scope == "path" || r.PathPattern != "" {
			if strings.TrimSpace(r.PathPattern) == "" {
				return fmt.Errorf("%s.path_pattern 不能为空", at)
			}
			switch r.PathMatch {
			case "", "exact", "prefix":
				if hasControl(r.PathPattern) {
					return fmt.Errorf("%s.path_pattern 含控制字符", at)
				}
			case "regex":
				if err := validateSafeRegex(at+".path_pattern", r.PathPattern); err != nil {
					return err
				}
			default:
				return fmt.Errorf("%s.path_match 非法 %q（可选 exact/prefix/regex）", at, r.PathMatch)
			}
		}
		switch r.Dimension {
		case "ip", "session", "ip+path", "session+path", "path", "global":
		default:
			return fmt.Errorf("%s.dimension 非法 %q", at, r.Dimension)
		}
		if len(r.Staircase) == 0 {
			if err := validateRateLimitStep(at, r.WindowSec, r.Threshold, r.Action, r.ActionTTLSec, in.MaxBanTTLSec); err != nil {
				return err
			}
		} else {
			if len(r.Staircase) > 8 {
				return fmt.Errorf("%s.staircase 最多 8 级", at)
			}
			for j, st := range r.Staircase {
				if err := validateRateLimitStep(fmt.Sprintf("%s.staircase[%d]", at, j), st.WindowSec, st.Threshold, st.Action, st.ActionTTLSec, in.MaxBanTTLSec); err != nil {
					return err
				}
			}
		}
		if r.SessionCookie != "" && !validCookieName(r.SessionCookie) {
			return fmt.Errorf("%s.session_cookie 非法: %q", at, r.SessionCookie)
		}
		for _, ip := range r.ExemptIPs {
			if err := validateIPOrCIDR(at+".exempt_ips", ip); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateRateLimitStep(at string, windowSec, threshold int, action string, ttlSec, maxBanTTL int) error {
	if windowSec < 1 || windowSec > 86400 {
		return fmt.Errorf("%s.window_sec 必须在 1–86400 之间", at)
	}
	if threshold < 1 || threshold > 10000000 {
		return fmt.Errorf("%s.threshold 必须在 1–10000000 之间", at)
	}
	switch action {
	case "challenge", "block", "ban", "throttle", "observe":
	default:
		return fmt.Errorf("%s.action 非法 %q（可选 challenge/block/ban/throttle/observe）", at, action)
	}
	if ttlSec < 0 || ttlSec > 86400 {
		return fmt.Errorf("%s.action_ttl_sec 必须在 0–86400 之间", at)
	}
	if action == "ban" && maxBanTTL > 0 && ttlSec > maxBanTTL {
		return fmt.Errorf("%s.action_ttl_sec (%d) 超出管理员封禁上限 (%d)", at, ttlSec, maxBanTTL)
	}
	return nil
}

// ReplayProtectionConfig configures 17C.4 anti-replay nonces.
type ReplayProtectionConfig struct {
	Enabled       bool     `json:"enabled"`
	Methods       []string `json:"methods,omitempty"`
	ScopePaths    []string `json:"scope_paths,omitempty"`
	ExemptPaths   []string `json:"exempt_paths,omitempty"`
	NonceTTLSec   int      `json:"nonce_ttl_sec,omitempty"`
	GraceWindowMs int      `json:"grace_window_ms,omitempty"`
	CompatMode    string   `json:"compat_mode,omitempty"` // observe | challenge | allow
	InjectMode    string   `json:"inject_mode,omitempty"` // auto | header_only | form_only
	MaxEntries    int      `json:"max_entries,omitempty"`
}

// EffectiveReplayProtection returns a copy with 17C.4.4 defaults applied.
func EffectiveReplayProtection(in *ReplayProtectionConfig) ReplayProtectionConfig {
	var c ReplayProtectionConfig
	if in != nil {
		c = *in
		c.Methods = append([]string(nil), in.Methods...)
		c.ScopePaths = append([]string(nil), in.ScopePaths...)
		c.ExemptPaths = append([]string(nil), in.ExemptPaths...)
	}
	if len(c.Methods) == 0 {
		c.Methods = []string{"POST", "PUT", "PATCH", "DELETE"}
	}
	if c.NonceTTLSec <= 0 {
		c.NonceTTLSec = 300
	}
	if in == nil || (in.GraceWindowMs == 0 && !in.Enabled) {
		c.GraceWindowMs = 2000
	} else if c.GraceWindowMs == 0 && in.GraceWindowMs == 0 {
		// Explicit 0 disables grace window; preserve 0 when enabled and explicitly set?
		// Keep default 2000 when unset via helper only when negative? No: use 2000 if unset in Validate/default.
	}
	if c.CompatMode == "" {
		c.CompatMode = "observe"
	}
	if c.InjectMode == "" {
		c.InjectMode = "auto"
	}
	if c.MaxEntries <= 0 {
		c.MaxEntries = 65536
	}
	return c
}

// ValidateReplayProtection enforces 17C.4.4 bounds.
func ValidateReplayProtection(in *ReplayProtectionConfig) error {
	if in == nil {
		return nil
	}
	if in.NonceTTLSec < 0 || (in.NonceTTLSec > 0 && (in.NonceTTLSec < 10 || in.NonceTTLSec > 86400)) {
		return fmt.Errorf("replay_protection.nonce_ttl_sec 必须在 10–86400 秒之间")
	}
	if in.GraceWindowMs < 0 || in.GraceWindowMs > 30000 {
		return fmt.Errorf("replay_protection.grace_window_ms 必须在 0–30000 毫秒之间")
	}
	if in.MaxEntries < 0 || in.MaxEntries > 1000000 {
		return fmt.Errorf("replay_protection.max_entries 必须在 0–1000000 之间")
	}
	switch in.CompatMode {
	case "", "observe", "challenge", "allow":
	default:
		return fmt.Errorf("replay_protection.compat_mode 非法 %q（可选 observe/challenge/allow）", in.CompatMode)
	}
	switch in.InjectMode {
	case "", "auto", "header_only", "form_only":
	default:
		return fmt.Errorf("replay_protection.inject_mode 非法 %q（可选 auto/header_only/form_only）", in.InjectMode)
	}
	for _, m := range in.Methods {
		switch strings.ToUpper(strings.TrimSpace(m)) {
		case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
		default:
			return fmt.Errorf("replay_protection.methods 含非法方法 %q", m)
		}
	}
	for _, pat := range in.ScopePaths {
		if err := validatePathPattern("replay_protection.scope_paths", pat); err != nil {
			return err
		}
	}
	for _, pat := range in.ExemptPaths {
		if err := validatePathPattern("replay_protection.exempt_paths", pat); err != nil {
			return err
		}
	}
	return nil
}

func validCookieName(name string) bool {
	if len(name) == 0 || len(name) > 64 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

func validatePathPattern(field, pat string) error {
	s := strings.TrimSpace(pat)
	if s == "" || hasControl(s) || len(s) > 256 {
		return fmt.Errorf("%s 含非法路径模式 %q", field, pat)
	}
	if strings.HasPrefix(s, "regex:") {
		return validateSafeRegex(field, strings.TrimPrefix(s, "regex:"))
	}
	return nil
}

func validateSafeRegex(field, expr string) error {
	if expr == "" || len(expr) > 256 || hasControl(expr) {
		return fmt.Errorf("%s 正则表达式为空、过长或含控制字符", field)
	}
	// Go regexp uses RE2 (linear time, immune to catastrophic backtracking).
	if _, err := regexp.Compile(expr); err != nil {
		return fmt.Errorf("%s 正则编译失败: %v", field, err)
	}
	return nil
}

func validateIPOrCIDR(field, raw string) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return fmt.Errorf("%s 含空条目", field)
	}
	if strings.Contains(s, "/") {
		if _, err := netip.ParsePrefix(s); err != nil {
			return fmt.Errorf("%s 非法 CIDR %q", field, raw)
		}
		return nil
	}
	if _, err := netip.ParseAddr(s); err != nil {
		return fmt.Errorf("%s 非法 IP %q", field, raw)
	}
	return nil
}
