package rules

import "strings"

// containsWord follows SecLang's byte contract: only adjacent ASCII letters
// prevent a match. Digits, underscores and non-ASCII bytes are boundaries.
func containsWord(input, target string) bool {
	if target == "" {
		return true
	}
	for start := 0; start <= len(input)-len(target); {
		n := strings.Index(input[start:], target)
		if n < 0 {
			return false
		}
		pos := start + n
		end := pos + len(target)
		if (pos == 0 || !wordASCIILetter(input[pos-1])) &&
			(end == len(input) || !wordASCIILetter(input[end])) {
			return true
		}
		// A rejected occurrence can overlap a later valid occurrence.
		start = pos + 1
	}
	return false
}

func wordASCIILetter(b byte) bool {
	return b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z'
}
