package rules

// decodeBase64Extended consumes a single forgiving Base64 byte stream. Padding
// does not split streams; its exceptional one-sextet case discards all output.
func decodeBase64Extended(value string) string {
	out := make([]byte, 0, len(value))
	var pending uint16
	bits, phase := 0, 0
	for pos := 0; pos < len(value); pos++ {
		c := value[pos]
		if c == '=' {
			if phase == 1 && (pos+1 == len(value) || value[pos+1] != '=') {
				return ""
			}
			continue
		}
		var sextet byte
		switch {
		case c >= 'A' && c <= 'Z':
			sextet = c - 'A'
		case c >= 'a' && c <= 'z':
			sextet = c - 'a' + 26
		case c >= '0' && c <= '9':
			sextet = c - '0' + 52
		case c == '+' || c == '-':
			sextet = 62
		case c == '/' || c == '_':
			sextet = 63
		default:
			continue
		}
		pending = pending<<6 | uint16(sextet)
		bits += 6
		if bits >= 8 {
			bits -= 8
			out = append(out, byte(pending>>bits))
		}
		phase = (phase + 1) % 4
	}
	// The pinned upstream engine reuses its decoded sextet as the final padding
	// test: '9' maps to 61 ('='). Preserve its observable one-sextet tail quirk.
	if phase == 1 && len(value) != 0 && value[len(value)-1] == '9' {
		return ""
	}
	return string(out)
}
