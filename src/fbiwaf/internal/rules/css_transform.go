package rules

import "strings"

// decodeRuleCSS follows the SecLang byte-oriented CSS escape transform, not
// browser Unicode parsing. It consumes at most six hex digits and one ASCII
// whitespace byte, and never scans its output for further escapes.
func decodeRuleCSS(value string) string {
	if !strings.Contains(value, "\\") {
		return value
	}
	var out strings.Builder
	out.Grow(len(value))
	for i := 0; i < len(value); {
		if value[i] != '\\' {
			out.WriteByte(value[i])
			i++
			continue
		}
		i++
		if i == len(value) {
			break // A terminal backslash is a continuation to nothing.
		}
		start, number := i, 0
		for i < len(value) && i-start < 6 {
			digit := urlHexNibble(value[i])
			if digit < 0 {
				break
			}
			number = number*16 + digit
			i++
		}
		if i != start {
			decoded := byte(number)
			if number >= 0xff01 && number <= 0xff5e {
				decoded += 0x20
			}
			out.WriteByte(decoded)
			if i < len(value) && cssWhitespace(value[i]) {
				i++
			}
			continue
		}
		if value[i] != '\n' {
			out.WriteByte(value[i])
		}
		i++
	}
	return out.String()
}

func cssWhitespace(c byte) bool {
	return c == ' ' || c >= '\t' && c <= '\r'
}
