package rules

import "strings"

// decodeHTMLEntities implements the byte-oriented SecLang transformation, not
// HTML5 text parsing. Numeric overflow follows Linux's signed 64-bit strtol on
// every host. Output is never rescanned; another layer requires another t:.
func decodeHTMLEntities(value string) string {
	if !strings.Contains(value, "&") {
		return value
	}
	var out strings.Builder
	out.Grow(len(value))
	for i := 0; i < len(value); {
		if value[i] != '&' || i+1 == len(value) {
			out.WriteByte(value[i])
			i++
			continue
		}
		j := i + 1
		var decoded byte
		if value[j] == '#' {
			j++
			base := uint64(10)
			if j < len(value) && (value[j] == 'x' || value[j] == 'X') {
				base = 16
				j++
			}
			start := j
			const max = uint64(1<<63 - 1)
			var number uint64
			for j < len(value) {
				digit := urlHexNibble(value[j])
				if digit < 0 || uint64(digit) >= base {
					break
				}
				if number > (max-uint64(digit))/base {
					number = max
				} else {
					number = number*base + uint64(digit)
				}
				j++
			}
			if j == start {
				out.WriteByte('&')
				i++
				continue
			}
			decoded = byte(number)
		} else {
			for j < len(value) && htmlEntityAlnum(value[j]) {
				j++
			}
			var ok bool
			decoded, ok = htmlEntityByte(value[i+1 : j])
			if !ok {
				out.WriteString(value[i:j])
				i = j
				continue
			}
		}
		if j < len(value) && value[j] == ';' {
			j++
		}
		out.WriteByte(decoded)
		i = j
	}
	return out.String()
}

func htmlEntityAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
}

// The 44 single-byte names from ModSecurity 98f35453, derived there from
// WHATWG entities: ASCII plus NBSP and SHY. Match the entire alphanumeric token
// to avoid decoding unknown names such as &ltest; as a known prefix.
func htmlEntityByte(name string) (byte, bool) {
	if len(name) == 0 || len(name) > 16 {
		return 0, false
	}
	switch strings.ToLower(name) {
	case "amp":
		return '&', true
	case "apos":
		return '\'', true
	case "ast", "midast":
		return '*', true
	case "bsol":
		return '\\', true
	case "colon":
		return ':', true
	case "comma":
		return ',', true
	case "commat":
		return '@', true
	case "diacriticalgrave", "grave":
		return '`', true
	case "dollar":
		return '$', true
	case "equals":
		return '=', true
	case "excl":
		return '!', true
	case "gt":
		return '>', true
	case "hat":
		return '^', true
	case "lbrace", "lcub":
		return '{', true
	case "lbrack", "lsqb":
		return '[', true
	case "lowbar", "underbar":
		return '_', true
	case "lpar":
		return '(', true
	case "lt":
		return '<', true
	case "nbsp", "nonbreakingspace":
		return 0xa0, true
	case "newline":
		return '\n', true
	case "num":
		return '#', true
	case "percnt":
		return '%', true
	case "period":
		return '.', true
	case "plus":
		return '+', true
	case "quest":
		return '?', true
	case "quot":
		return '"', true
	case "rbrace", "rcub":
		return '}', true
	case "rbrack", "rsqb":
		return ']', true
	case "rpar":
		return ')', true
	case "semi":
		return ';', true
	case "shy":
		return 0xad, true
	case "sol":
		return '/', true
	case "tab":
		return '\t', true
	case "verbar", "vert", "verticalline":
		return '|', true
	}
	return 0, false
}
