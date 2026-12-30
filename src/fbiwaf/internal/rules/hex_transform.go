package rules

import "strings"

// sqlHexDecode decodes complete byte pairs after inline SQL 0x/0X prefixes.
// It consumes original bytes once and keeps incomplete or invalid suffixes.
func sqlHexDecode(value string) string {
	if !strings.Contains(value, "0x") && !strings.Contains(value, "0X") {
		return value
	}
	out := make([]byte, 0, len(value))
	for pos := 0; pos < len(value); {
		if pos+3 < len(value) && value[pos] == '0' && (value[pos+1] == 'x' || value[pos+1] == 'X') && urlHexNibble(value[pos+2]) >= 0 && urlHexNibble(value[pos+3]) >= 0 {
			pos += 2
			for pos+1 < len(value) {
				hi, lo := urlHexNibble(value[pos]), urlHexNibble(value[pos+1])
				if hi < 0 || lo < 0 {
					break
				}
				out = append(out, byte(hi<<4|lo))
				pos += 2
			}
			continue
		}
		out = append(out, value[pos])
		pos++
	}
	return string(out)
}
