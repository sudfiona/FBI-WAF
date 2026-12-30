package config

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// Hotlink restricts GET/HEAD requests in PathGlobs to explicitly allowed
// Referer origins. Patterns use path.Match on URL.Path after its single URL
// decoding pass; wildcards do not cross slashes. No Host-derived trust is added.
type Hotlink struct {
	Enabled           bool     `json:"enabled"`
	PathGlobs         []string `json:"path_globs"`
	AllowedOrigins    []string `json:"allowed_origins"`
	AllowEmptyReferer bool     `json:"allow_empty_referer"`
}

// ValidateHotlink checks supplied fields even when the feature is disabled.
// Validation never rewrites the operator's configuration.
func ValidateHotlink(h Hotlink) error {
	if h.Enabled && len(h.PathGlobs) == 0 {
		return fmt.Errorf("hotlink.path_globs: enabled hotlink requires 1-64 patterns")
	}
	if err := ValidateTamperGlobs(h.PathGlobs); err != nil {
		return fmt.Errorf("%s", strings.Replace(err.Error(), "tamper_glob", "hotlink.path_globs", 1))
	}
	if len(h.AllowedOrigins) > 64 || h.Enabled && len(h.AllowedOrigins) == 0 {
		return fmt.Errorf("hotlink.allowed_origins: require 1-64 origins when enabled, at most 64 when disabled")
	}
	seen := make(map[string]bool, len(h.AllowedOrigins))
	for i, raw := range h.AllowedOrigins {
		origin, err := NormalizeHotlinkOrigin(raw)
		if err != nil {
			return fmt.Errorf("hotlink.allowed_origins[%d]: %w", i, err)
		}
		if seen[origin] {
			return fmt.Errorf("hotlink.allowed_origins[%d]: duplicate normalized origin", i)
		}
		seen[origin] = true
	}
	return nil
}

// NormalizeHotlinkOrigin accepts only an absolute HTTP(S) origin (an optional
// single trailing slash is allowed). Callers parsing a Referer must first
// validate that URL and remove its path/query/fragment. Unicode IDNs are rejected;
// ASCII punycode is accepted as ordinary DNS LDH labels without IDNA conversion.
// DNS trailing dots and legacy numeric IPv4 spellings are rejected. Normalizing
// here is for comparison only, not a mutation of the stored configuration.
func NormalizeHotlinkOrigin(raw string) (string, error) {
	if len(raw) == 0 || len(raw) > 2048 {
		return "", fmt.Errorf("origin must contain 1-2048 ASCII bytes")
	}
	for i := range raw {
		if raw[i] <= ' ' || raw[i] >= 0x7f {
			return "", fmt.Errorf("origin must contain ASCII without whitespace or controls")
		}
	}
	if strings.ContainsAny(raw, "%?#\\") {
		return "", fmt.Errorf("origin must not contain percent escapes, query, fragment or backslash")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") {
		return "", fmt.Errorf("require an absolute HTTP(S) origin without credentials or path")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("origin scheme must be http or https")
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || strings.HasSuffix(u.Host, ":") {
		return "", fmt.Errorf("origin requires a hostname and a nonempty explicit port")
	}
	if ip, e := netip.ParseAddr(host); e == nil {
		if ip.Zone() != "" || ip.Is6() != strings.HasPrefix(u.Host, "[") {
			return "", fmt.Errorf("origin IP must use standard IPv4 or bracketed IPv6 syntax")
		}
		host = ip.String()
	} else if strings.ContainsAny(u.Host, "[]") || !hotlinkDNSName(host) {
		return "", fmt.Errorf("origin requires an ASCII DNS hostname or valid IP literal")
	}
	port := u.Port()
	if port != "" {
		n, e := strconv.Atoi(port)
		if e != nil || n < 1 || n > 65535 {
			return "", fmt.Errorf("origin port must be 1-65535")
		}
		port = strconv.Itoa(n)
		if scheme == "http" && n == 80 || scheme == "https" && n == 443 {
			port = ""
		}
	}
	if port != "" {
		host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return scheme + "://" + host, nil
}

func hotlinkDNSName(host string) bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range label {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	// Browsers may interpret a numeric final label as a legacy IPv4 address.
	// IP literals have already passed netip's strict parser above.
	last := labels[len(labels)-1]
	if _, err := strconv.ParseUint(last, 10, 64); err == nil || strings.Trim(last, "0123456789") == "" {
		return false
	}
	if strings.HasPrefix(last, "0x") {
		if _, err := strconv.ParseUint(last[2:], 16, 64); err == nil {
			return false
		}
	}
	return true
}
