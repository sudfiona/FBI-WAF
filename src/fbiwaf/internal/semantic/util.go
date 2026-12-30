package semantic

import (
	"net/url"
	"regexp"
	"strings"
)

// Finding is a semantic detection hit.
type Finding struct {
	Type     string
	Severity string
	Score    int
	Msg      string
	Evidence string
	Field    string
}

var (
	reWS      = regexp.MustCompile(`[\s\x00]+`)
	reComment = regexp.MustCompile(`(?s)/\*!?\d*.*?\*/`)
)

// decodeAll removes the most common evasions: percent encoding (twice),
// HTML entities, JS unicode escapes and C-style hex escapes.
func decodeAll(s string) string {
	out := s
	for i := 0; i < 2; i++ {
		if d, err := url.QueryUnescape(out); err == nil && d != out {
			out = d
		}
	}
	out = htmlUnescape(out)
	out = jsUnescape(out)
	return out
}

func htmlUnescape(s string) string {
	if !strings.Contains(s, "&") {
		return s
	}
	re := regexp.MustCompile(`&(#[xX]?[0-9a-fA-F]+|[a-zA-Z]+);`)
	return re.ReplaceAllStringFunc(s, func(m string) string {
		body := m[1 : len(m)-1]
		var r rune
		switch {
		case strings.HasPrefix(body, "#x"), strings.HasPrefix(body, "#X"):
			if v, ok := parseHex(body[2:]); ok {
				r = rune(v)
			} else {
				return m
			}
		case strings.HasPrefix(body, "#"):
			if v, ok := parseDec(body[1:]); ok {
				r = rune(v)
			} else {
				return m
			}
		default:
			if v, ok := htmlEntities[strings.ToLower(body)]; ok {
				return v
			}
			return m
		}
		if r == 0 {
			return m
		}
		return string(r)
	})
}

var htmlEntities = map[string]string{
	"lt": "<", "gt": ">", "quot": "\"", "apos": "'", "amp": "&", "nbsp": " ",
	"colon": ":", "sol": "/", "lpar": "(", "rpar": ")", "period": ".", "comma": ",",
	"semi": ";", "equals": "=", "quest": "?", "num": "#", "percnt": "%",
	"lbrace": "{", "rbrace": "}", "lsqb": "[", "rsqb": "]",
}

func parseHex(s string) (int64, bool) {
	var v int64
	if s == "" {
		return 0, false
	}
	for _, c := range s {
		var d int64
		switch {
		case c >= '0' && c <= '9':
			d = int64(c - '0')
		case c >= 'a' && c <= 'f':
			d = int64(c-'a') + 10
		case c >= 'A' && c <= 'F':
			d = int64(c-'A') + 10
		default:
			return 0, false
		}
		v = v*16 + d
		if v > 0x10FFFF {
			return 0, false
		}
	}
	return v, true
}

func parseDec(s string) (int64, bool) {
	var v int64
	if s == "" {
		return 0, false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, false
		}
		v = v*10 + int64(c-'0')
		if v > 0x10FFFF {
			return 0, false
		}
	}
	return v, true
}

var reJSUni = regexp.MustCompile(`\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})`)

func jsUnescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	return reJSUni.ReplaceAllStringFunc(s, func(m string) string {
		body := m[2:]
		base := 16
		v, ok := parseBase(body, base)
		if !ok || v == 0 {
			return m
		}
		return string(rune(v))
	})
}

func parseBase(s string, base int) (int64, bool) {
	var v int64
	for _, c := range s {
		var d int64
		switch {
		case c >= '0' && c <= '9':
			d = int64(c - '0')
		case c >= 'a' && c <= 'f':
			d = int64(c-'a') + 10
		case c >= 'A' && c <= 'F':
			d = int64(c-'A') + 10
		default:
			return 0, false
		}
		if d >= int64(base) {
			return 0, false
		}
		v = v*int64(base) + d
	}
	return v, true
}

// normalize prepares text for structural matching.
func normalize(s string) string {
	out := strings.ToLower(decodeAll(s))
	out = reComment.ReplaceAllString(out, " ")
	out = strings.ReplaceAll(out, "+", " ")
	out = reWS.ReplaceAllString(out, " ")
	return strings.TrimSpace(out)
}

func severityOf(score int) string {
	switch {
	case score >= 8:
		return "CRITICAL"
	case score >= 6:
		return "HIGH"
	case score >= 4:
		return "MEDIUM"
	case score >= 2:
		return "LOW"
	}
	return "INFO"
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
