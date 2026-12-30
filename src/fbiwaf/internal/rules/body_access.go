package rules

import "fbiwaf/internal/tx"

// requestArgumentVisible controls the rule view, never the buffered request or
// origin replay. Header/query/cookie values remain independently inspectable.
func requestArgumentVisible(t *tx.Transaction, p tx.Pair) bool {
	if !t.BodyAccessOff {
		return true
	}
	switch p.Where {
	case "post", "json", "multipart":
		return false
	}
	return true
}

func requestBodyVariable(name string) bool {
	switch name {
	case "REQUEST_BODY", "REQUEST_BODY_LENGTH", "FILES", "FILES_NAMES", "FILES_SIZES":
		return true
	}
	return false
}
