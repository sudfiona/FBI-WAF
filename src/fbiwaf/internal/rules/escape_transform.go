package rules

import "strings"

// decodeRuleEscapes scans one original byte layer. JS uses low-byte Unicode
// and one-byte octal prefixes; ANSI C has no Unicode and wraps three octal digits.
func decodeRuleEscapes(value string, javascript bool) string {
	if !strings.Contains(value, "\\") {
		return value
	}
	out := make([]byte, 0, len(value))
	for pos := 0; pos < len(value); {
		if value[pos] != '\\' || pos+1 == len(value) {
			out = append(out, value[pos])
			pos++
			continue
		}
		next := value[pos+1]
		if javascript && next == 'u' && pos+5 < len(value) {
			a, b := urlHexNibble(value[pos+2]), urlHexNibble(value[pos+3])
			c, d := urlHexNibble(value[pos+4]), urlHexNibble(value[pos+5])
			if a >= 0 && b >= 0 && c >= 0 && d >= 0 {
				low := byte(c<<4 | d)
				if a == 15 && b == 15 && low > 0 && low < 0x5f {
					low += 0x20
				}
				out = append(out, low)
				pos += 6
				continue
			}
		}
		if (next == 'x' || (!javascript && next == 'X')) && pos+3 < len(value) {
			hi, lo := urlHexNibble(value[pos+2]), urlHexNibble(value[pos+3])
			if hi >= 0 && lo >= 0 {
				out = append(out, byte(hi<<4|lo))
				pos += 4
				continue
			}
		}
		if next >= '0' && next <= '7' {
			digits := 1
			for digits < 3 && pos+1+digits < len(value) && value[pos+1+digits] >= '0' && value[pos+1+digits] <= '7' {
				digits++
			}
			if javascript && digits == 3 && next > '3' {
				digits = 2
			}
			number := 0
			for i := 0; i < digits; i++ {
				number = number*8 + int(value[pos+1+i]-'0')
			}
			out = append(out, byte(number))
			pos += digits + 1
			continue
		}
		// Named controls and all other escapes consume exactly the next byte.
		switch next {
		case 'a':
			next = '\a'
		case 'b':
			next = '\b'
		case 'f':
			next = '\f'
		case 'n':
			next = '\n'
		case 'r':
			next = '\r'
		case 't':
			next = '\t'
		case 'v':
			next = '\v'
		}
		out = append(out, next)
		pos += 2
	}
	return string(out)
}
