package rules

// ruleEqInteger implements the fixed upstream eq operator's std::stoi contract:
// C-locale leading whitespace, signed decimal prefix, and int32 range. Invalid
// input and overflow both map to zero. Ordered operators have a separate
// conversion contract and must not use this helper implicitly.
func ruleEqInteger(value string) int32 {
	pos := 0
	for pos < len(value) {
		switch value[pos] {
		case ' ', '\t', '\n', '\r', '\v', '\f':
			pos++
			continue
		}
		break
	}
	negative := false
	if pos < len(value) && (value[pos] == '+' || value[pos] == '-') {
		negative = value[pos] == '-'
		pos++
	}
	limit := uint32(2147483647)
	if negative {
		limit++
	}
	var magnitude uint32
	for pos < len(value) && value[pos] >= '0' && value[pos] <= '9' {
		digit := uint32(value[pos] - '0')
		if magnitude > (limit-digit)/10 {
			return 0
		}
		magnitude = magnitude*10 + digit
		pos++
	}
	if negative {
		return int32(-int64(magnitude))
	}
	return int32(magnitude)
}

// ruleOrderedInteger reads the atoll-style signed decimal prefix used by the
// ordered operators. Since atoll overflow is not portable, the product fixes
// that case to signed64 saturation. It must remain separate from eq's int32
// conversion, whose overflow result is zero.
func ruleOrderedInteger(value string) int64 {
	pos := 0
	for pos < len(value) {
		switch value[pos] {
		case ' ', '\t', '\n', '\r', '\v', '\f':
			pos++
			continue
		}
		break
	}
	negative := false
	if pos < len(value) && (value[pos] == '+' || value[pos] == '-') {
		negative = value[pos] == '-'
		pos++
	}
	const maximum = uint64(1<<63 - 1)
	limit := maximum
	if negative {
		limit++
	}
	var magnitude uint64
	for pos < len(value) && value[pos] >= '0' && value[pos] <= '9' {
		digit := uint64(value[pos] - '0')
		if magnitude > (limit-digit)/10 {
			if negative {
				return -1 << 63
			}
			return int64(maximum)
		}
		magnitude = magnitude*10 + digit
		pos++
	}
	if negative {
		if magnitude == 1<<63 {
			return -1 << 63
		}
		return -int64(magnitude)
	}
	return int64(magnitude)
}
