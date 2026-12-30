package fusion

import (
	"fmt"
	"net/url"
	"path"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ParameterWhitelistEntry permits one complete query on one exact path and
// method. Parameters contain decoded query keys/values, never cookies or forms.
type ParameterWhitelistEntry struct {
	Path       string            `json:"path"`
	Method     string            `json:"method"`
	Parameters map[string]string `json:"parameters"`
}

func boundedParameterText(s string, max int) bool {
	if len(s) > max || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// canonicalParameterPath deliberately excludes escaped/ambiguous paths so the
// whitelist cannot disagree with an upstream's decoding or path cleaning.
func canonicalParameterPath(p string) bool {
	if p == "" || !boundedParameterText(p, 2048) || !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.ContainsAny(p, "\\%?#") || path.Clean(p) != p {
		return false
	}
	u, err := url.ParseRequestURI(p)
	return err == nil && u.Path == p && u.EscapedPath() == p && u.RawQuery == "" && !u.ForceQuery
}

func (e ParameterWhitelistEntry) Validate() error {
	if e.Method != "GET" && e.Method != "HEAD" {
		return fmt.Errorf("parameter whitelist method must be GET or HEAD")
	}
	if !canonicalParameterPath(e.Path) {
		return fmt.Errorf("parameter whitelist path must be canonical and at most 2048 bytes")
	}
	if len(e.Parameters) < 1 || len(e.Parameters) > 32 {
		return fmt.Errorf("parameter whitelist requires between 1 and 32 parameters")
	}
	for k, v := range e.Parameters {
		if k == "" || !boundedParameterText(k, 256) || !boundedParameterText(v, 2048) {
			return fmt.Errorf("parameter whitelist keys/values must be bounded text without control characters")
		}
	}
	return nil
}

func (e ParameterWhitelistEntry) Equal(other ParameterWhitelistEntry) bool {
	if e.Path != other.Path || e.Method != other.Method || len(e.Parameters) != len(other.Parameters) {
		return false
	}
	for k, v := range e.Parameters {
		if actual, ok := other.Parameters[k]; !ok || actual != v {
			return false
		}
	}
	return true
}

func parameterWhitelist(c HTTPContext, entries []ParameterWhitelistEntry) bool {
	if len(entries) == 0 || (c.Method != "GET" && c.Method != "HEAD") || len(c.RawBody) != 0 || c.BodyTruncated {
		return false
	}
	// A detached snapshot with framing indicating an unobserved body is unsafe.
	for k, v := range c.Headers {
		if (strings.EqualFold(k, "Content-Length") && strings.TrimSpace(v) != "0") || (strings.EqualFold(k, "Transfer-Encoding") && v != "") {
			return false
		}
	}
	u, err := url.ParseRequestURI(c.URI)
	if err != nil || u.IsAbs() || u.Host != "" || u.Fragment != "" || !canonicalParameterPath(u.Path) || u.RawPath != "" || u.EscapedPath() != strings.SplitN(c.URI, "?", 2)[0] || c.RawPath != u.Path {
		return false
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil || len(query) == 0 || len(query) > 32 {
		return false
	}
	for _, values := range query {
		if len(values) != 1 {
			return false // Reject HPP even if every repeated value is identical.
		}
	}
	for _, entry := range entries {
		if entry.Method != c.Method || entry.Path != u.Path || len(entry.Parameters) != len(query) {
			continue
		}
		matched := true
		for key, value := range entry.Parameters {
			actual, ok := query[key]
			if !ok || actual[0] != value {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}
