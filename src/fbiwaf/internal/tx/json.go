package tx

import (
	"strconv"
	"strings"
	"unicode/utf8"
)

// jsonFlattener walks JSON text without allocating an intermediate tree.
// It is intentionally forgiving: malformed input yields whatever keys were
// recognised, which is what a WAF wants when inspecting hostile payloads.
type jsonFlattener struct {
	t    *Transaction
	max  int
	seen int
}

func newJSONFlattener(t *Transaction) *jsonFlattener {
	return &jsonFlattener{t: t, max: 4096}
}

func (j *jsonFlattener) walk(s string, depth int) {
	if depth > 24 || j.seen > j.max {
		return
	}
	i := 0
	for i < len(s) {
		// find key
		if s[i] != '"' {
			i++
			continue
		}
		key, ni, ok := readJSONString(s, i)
		if !ok {
			return
		}
		k := strings.TrimLeft(s[ni:], " \t\r\n")
		if len(k) == 0 || k[0] != ':' {
			i = ni
			continue
		}
		rest := strings.TrimLeft(k[1:], " \t\r\n")
		off := len(s) - len(rest)
		switch {
		case len(rest) > 0 && rest[0] == '"':
			val, nv, ok2 := readJSONString(rest, 0)
			if ok2 {
				j.t.Args.Add(key, val, "json")
				j.seen++
				i = off + nv
			} else {
				i = off + 1
			}
		case len(rest) > 0 && (rest[0] == '{' || rest[0] == '['):
			// Recurse into nested object/array text.
			end := matchBracket(rest)
			if end <= 0 {
				end = len(rest)
			}
			j.walk(rest[1:end], depth+1)
			i = off + end
		default:
			val, nv := readJSONScalar(rest)
			if val != "" {
				j.t.Args.Add(key, val, "json")
				j.seen++
			}
			i = off + nv
		}
	}
}

func readJSONString(s string, start int) (string, int, bool) {
	if start >= len(s) || s[start] != '"' {
		return "", start, false
	}
	var b strings.Builder
	i := start + 1
	for i < len(s) {
		c := s[i]
		if c == '\\' && i+1 < len(s) {
			n := s[i+1]
			switch n {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case 'r':
				b.WriteByte('\r')
			case 'b':
				b.WriteByte('\b')
			case 'f':
				b.WriteByte('\f')
			case 'u':
				if i+5 < len(s) {
					if r, err := strconv.ParseUint(s[i+2:i+6], 16, 32); err == nil {
						b.WriteRune(rune(r))
						i += 4
					}
				}
			default:
				b.WriteByte(n)
			}
			i += 2
			continue
		}
		if c == '"' {
			return b.String(), i + 1, true
		}
		b.WriteByte(c)
		i++
	}
	return b.String(), len(s), false
}

func readJSONScalar(s string) (string, int) {
	i := 0
	for i < len(s) && s[i] != ',' && s[i] != '}' && s[i] != ']' && s[i] != '\n' {
		i++
	}
	return strings.TrimSpace(s[:i]), i
}

func matchBracket(s string) int {
	if len(s) == 0 {
		return 0
	}
	open := s[0]
	close := byte('}')
	if open == '[' {
		close = ']'
	}
	depth := 0
	inStr := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inStr {
			if c == '\\' {
				i++
				continue
			}
			if c == '"' {
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
		case open:
			depth++
		case close:
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return len(s)
}

// GoodUTF8 reports whether b holds valid UTF-8 text.
func GoodUTF8(b []byte) bool { return utf8.Valid(b) }
