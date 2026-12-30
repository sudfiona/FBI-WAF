package rules

// maxRegexInput caps how many bytes of a single value are handed to RE2.
// Go's regexp guarantees linear matching time, but scanning large values across
// many rules still has a cost. This byte budget bounds per-rule input, and may
// omit matches beyond the prefix; it is not a full-body coverage guarantee.
const maxRegexInput = 128 << 10

func clipRegexInput(v string) string {
	if len(v) <= maxRegexInput {
		return v
	}
	return v[:maxRegexInput]
}
