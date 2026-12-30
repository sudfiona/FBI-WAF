package rules

import "strings"

// normalizeRuleWhitespace fixes the C-locale byte contract independently of
// Unicode categories. Removal also drops each C2/A0 byte, as SecLang specifies;
// it intentionally does not decode UTF-8 NBSP or other Unicode whitespace.
func normalizeRuleWhitespace(v string, remove bool) string {
	var out strings.Builder
	out.Grow(len(v))
	inSpace := false
	for i := 0; i < len(v); i++ {
		c := v[i]
		space := c == ' ' || (c >= '\t' && c <= '\r')
		if remove {
			if !space && c != 0xc2 && c != 0xa0 {
				out.WriteByte(c)
			}
			continue
		}
		if space {
			if !inSpace {
				out.WriteByte(' ')
			}
		} else {
			out.WriteByte(c)
		}
		inSpace = space
	}
	return out.String()
}
