package rules

import (
	"strings"
	"unicode"
)

// phraseMatcher is an immutable Aho-Corasick trie. Only ASCII case is folded;
// Unicode and arbitrary binary bytes retain their exact representation.
type phraseMatcher struct{ nodes []phraseNode }
type phraseNode struct {
	next map[byte]int
	fail int
	hit  bool
}

func phraseLower(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}

func phraseSpace(c byte) bool {
	return c == ' ' || (c >= '\t' && c <= '\r')
}

// Strip only the rule-token wrapper. Generic unquote would consume the phrase
// language's own escapes before parsePMContent can interpret them.
func parsePhraseOp(raw string) (OpSpec, bool) {
	raw = strings.TrimLeftFunc(raw, unicode.IsSpace)
	if len(raw) >= 2 && (raw[0] == '\'' || raw[0] == '"') {
		raw = strings.TrimSpace(raw)
		if len(raw) >= 2 && raw[len(raw)-1] == raw[0] {
			raw = raw[1 : len(raw)-1]
		}
	}
	op := OpSpec{}
	if strings.HasPrefix(raw, "!") {
		op.Negate = true
		raw = raw[1:]
	}
	if !strings.HasPrefix(raw, "@") {
		return OpSpec{}, false
	}
	end := strings.IndexByte(raw, ' ')
	if end < 0 {
		end = len(raw)
	}
	if !strings.EqualFold(raw[1:end], "pm") {
		return OpSpec{}, false
	}
	op.Name = "pm"
	if end < len(raw) {
		op.Arg = raw[end+1:]
	}
	op.phrases = compilePhrases(op.Arg)
	return op, true
}

// parsePMContent follows pm.cc's parse_pm_content, including its original-input
// fallback on invalid hex/escapes and its permissive unfinished binary blocks.
func parsePMContent(arg string) string {
	offset := 0
	for offset < len(arg) && (arg[offset] == ' ' || arg[offset] == '\t') {
		offset++
	}
	if offset == len(arg) {
		return arg
	}
	end := len(arg)
	if end-offset >= 2 && arg[offset] == '"' && arg[end-1] == '"' {
		offset++
		end--
	}
	if offset == end {
		return arg
	}
	out := make([]byte, 0, end-offset)
	bin, esc, half := false, false, false
	var high byte
	for i := offset; i < end; i++ {
		c := arg[i]
		switch {
		case c == '|':
			bin = !bin
		case !esc && c == '\\':
			esc = true
		case bin:
			n := strings.IndexByte("0123456789abcdef", phraseLower(c))
			if n < 0 {
				return arg
			}
			if half {
				out = append(out, high<<4|byte(n))
			} else {
				high = byte(n)
			}
			half = !half
		case esc:
			if c != ':' && c != ';' && c != '\\' && c != '"' {
				return arg
			}
			out = append(out, c)
			esc = false
		default:
			out = append(out, c)
		}
	}
	return string(out)
}

func compilePhrases(arg string) *phraseMatcher {
	content := parsePMContent(arg)
	var patterns []string
	for i := 0; i < len(content); {
		if phraseSpace(content[i]) {
			i++
			continue
		}
		start := i
		for i < len(content) && !phraseSpace(content[i]) {
			i++
		}
		patterns = append(patterns, content[start:i])
	}
	return compilePhraseList(patterns)
}

// compilePhraseList accepts already separated, literal patterns. File phrases
// keep embedded spaces and never pass through the inline pm escape language.
func compilePhraseList(patterns []string) *phraseMatcher {
	m := &phraseMatcher{nodes: []phraseNode{{}}}
	for _, pattern := range patterns {
		if pattern == "" {
			continue
		}
		state := 0
		for i := 0; i < len(pattern); i++ {
			c := phraseLower(pattern[i])
			next := m.nodes[state].next[c]
			if next == 0 {
				next = len(m.nodes)
				if m.nodes[state].next == nil {
					m.nodes[state].next = make(map[byte]int)
				}
				m.nodes[state].next[c] = next
				m.nodes = append(m.nodes, phraseNode{})
			}
			state = next
		}
		m.nodes[state].hit = true
	}
	queue := make([]int, 0, len(m.nodes))
	for _, child := range m.nodes[0].next {
		queue = append(queue, child)
	}
	for head := 0; head < len(queue); head++ {
		state := queue[head]
		for c, child := range m.nodes[state].next {
			fail := m.nodes[state].fail
			for fail != 0 && m.nodes[fail].next[c] == 0 {
				fail = m.nodes[fail].fail
			}
			m.nodes[child].fail = m.nodes[fail].next[c]
			m.nodes[child].hit = m.nodes[child].hit || m.nodes[m.nodes[child].fail].hit
			queue = append(queue, child)
		}
	}
	return m
}

func (m *phraseMatcher) match(input string) bool {
	state := 0
	for i := 0; i < len(input); i++ {
		c := phraseLower(input[i])
		for state != 0 && m.nodes[state].next[c] == 0 {
			state = m.nodes[state].fail
		}
		state = m.nodes[state].next[c]
		if m.nodes[state].hit {
			return true
		}
	}
	return false
}
