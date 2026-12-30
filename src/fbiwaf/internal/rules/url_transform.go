package rules

import "strings"

// decodeRuleURL decodes one non-strict SecLang URL layer. The Unicode variant
// uses the legacy IIS low-byte mapping, not UTF-8 Unicode decoding. No optional
// code-page mapping is configured by this engine.
func decodeRuleURL(value string, unicode bool) string {
	if !strings.ContainsAny(value, "%+") {
		return value
	}
	out := make([]byte, 0, len(value))
	for i := 0; i < len(value); {
		if value[i] == '%' {
			if unicode && i+1 < len(value) && (value[i+1] == 'u' || value[i+1] == 'U') {
				if i+5 < len(value) {
					a, b := urlHexNibble(value[i+2]), urlHexNibble(value[i+3])
					c, d := urlHexNibble(value[i+4]), urlHexNibble(value[i+5])
					if a >= 0 && b >= 0 && c >= 0 && d >= 0 {
						low := byte(c<<4 | d)
						if a == 15 && b == 15 && low > 0 && low < 0x5f {
							low += 0x20
						}
						out = append(out, low)
						i += 6
						continue
					}
				}
				// Keep an invalid %u prefix and inspect subsequent bytes normally.
				out = append(out, value[i], value[i+1])
				i += 2
				continue
			}
			if i+2 < len(value) {
				a, b := urlHexNibble(value[i+1]), urlHexNibble(value[i+2])
				if a >= 0 && b >= 0 {
					out = append(out, byte(a<<4|b))
					i += 3
					continue
				}
			}
		}
		c := value[i]
		if c == '+' {
			c = ' '
		}
		out = append(out, c)
		i++
	}
	return string(out)
}

func urlHexNibble(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	default:
		return -1
	}
}
