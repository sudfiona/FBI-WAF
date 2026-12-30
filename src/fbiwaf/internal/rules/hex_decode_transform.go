package rules

// decodeRuleHex applies SecLang's unsigned x2c arithmetic to each original
// byte pair, including non-hexadecimal bytes. A final unpaired byte is dropped.
// This is deliberately different from validating a hexadecimal representation.
func decodeRuleHex(value string) string {
	if len(value) < 2 {
		return ""
	}
	out := make([]byte, len(value)/2)
	for pos := range out {
		hi, lo := ruleHexDigit(value[pos*2]), ruleHexDigit(value[pos*2+1])
		out[pos] = hi*16 + lo
	}
	return string(out)
}

func ruleHexDigit(value byte) byte {
	if value >= 'A' {
		return (value & 0xdf) - 'A' + 10
	}
	return value - '0'
}
