package rules

import (
	"regexp/syntax"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// prefilter is a necessary-condition gate before Go's linear-time regexp matcher.
// Every AND clause must hold; a clause holds if any literal occurs. A false gate
// may skip regexp only when the syntax tree proves these literals necessary.
// Open branches and unsupported extraction shapes therefore produce inert gates.
type prefilter struct {
	clauses []clause
	fold    bool // ASCII literals are lowercased; Unicode cross-folds delegate to regexp.
}

type clause []string

const (
	maxClauses  = 6
	maxLiterals = 48
	minLiteral  = 2
)

func (p prefilter) usable() bool { return len(p.clauses) > 0 }

// extractPrefilter uses the same syntax and flags as regexp.Compile, rather than
// interpreting flags, escapes, class boundaries or quantifiers a second time.
func extractPrefilter(pattern string) prefilter {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return prefilter{}
	}
	p := necessaryPrefilter(re)
	p.fold = hasFoldCase(re)
	if p.fold {
		for _, c := range p.clauses {
			for i, lit := range c {
				c[i] = strings.ToLower(lit)
			}
		}
	}
	return p
}

func hasFoldCase(re *syntax.Regexp) bool {
	if re.Flags&syntax.FoldCase != 0 {
		return true
	}
	for _, sub := range re.Sub {
		if hasFoldCase(sub) {
			return true
		}
	}
	return false
}

func necessaryPrefilter(re *syntax.Regexp) prefilter {
	switch re.Op {
	case syntax.OpLiteral:
		var p prefilter
		start := 0
		flush := func(end int) {
			if end-start >= minLiteral {
				p = p.andClauses(prefilter{clauses: []clause{{string(re.Rune[start:end])}}})
			}
		}
		for i, r := range re.Rune {
			if r > utf8.RuneSelf-1 {
				flush(i)
				start = i + 1
			}
		}
		flush(len(re.Rune))
		return p
	case syntax.OpCharClass:
		var c clause
		for i := 0; i < len(re.Rune); i += 2 {
			lo, hi := re.Rune[i], re.Rune[i+1]
			// A class may contain Unicode fold variants. Never take just its
			// ASCII subset: a real match may use any of the other members.
			if lo < 0 || hi >= utf8.RuneSelf || int(hi-lo+1)+len(c) > 8 {
				return prefilter{}
			}
			for r := lo; r <= hi; r++ {
				c = append(c, string(r))
			}
		}
		if len(c) > 0 {
			return prefilter{clauses: []clause{c}}
		}
	case syntax.OpCapture, syntax.OpPlus:
		return necessaryPrefilter(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min > 0 {
			return necessaryPrefilter(re.Sub[0])
		}
	case syntax.OpConcat:
		var p prefilter
		for _, sub := range re.Sub {
			p = p.andClauses(necessaryPrefilter(sub))
		}
		return p
	case syntax.OpAlternate:
		var c clause
		seen := make(map[string]bool)
		for _, sub := range re.Sub {
			p := necessaryPrefilter(sub)
			if !p.usable() {
				return prefilter{} // one open branch makes the OR unconstrained
			}
			for _, lit := range p.bestClause() {
				if !seen[lit] {
					seen[lit] = true
					c = append(c, lit)
					if len(c) > maxLiterals {
						return prefilter{} // dropping OR choices would be unsound
					}
				}
			}
		}
		if len(c) > 0 {
			return prefilter{clauses: []clause{c}}
		}
	}
	// Anchors, any-char, no-match, empty, and optional expressions add no
	// constraint. This may do extra matching, but cannot suppress a real match.
	return prefilter{}
}

func (p prefilter) bestClause() clause {
	best, score := p.clauses[0], 0
	for _, c := range p.clauses {
		s := 0
		for _, lit := range c {
			s += len(lit)
		}
		if s > score {
			best, score = c, s
		}
	}
	return best
}

func (p prefilter) andClauses(other prefilter) prefilter {
	out := prefilter{clauses: append(append([]clause{}, p.clauses...), other.clauses...)}
	sort.SliceStable(out.clauses, func(i, j int) bool {
		return clauseCost(out.clauses[i]) < clauseCost(out.clauses[j])
	})
	if len(out.clauses) > maxClauses {
		out.clauses = out.clauses[:maxClauses] // dropping AND constraints only weakens
	}
	return out
}

func clauseCost(c clause) int {
	for _, lit := range c {
		if len(lit) != 1 {
			return 1 + len(lit)
		}
	}
	return 0
}

func opPrefilter(name, arg string) prefilter {
	if name == "rx" || name == "rxglobal" {
		return extractPrefilter(arg)
	}
	return prefilter{}
}

func (p prefilter) hit(v string) bool {
	if !p.usable() {
		return true
	}
	if p.fold {
		for i := 0; i < len(v); {
			if v[i] < utf8.RuneSelf {
				i++
				continue
			}
			r, size := utf8.DecodeRuneInString(v[i:])
			i += size
			// Only non-ASCII runes whose simple-fold cycle reaches ASCII can
			// satisfy an ASCII literal (e.g. K/K and S/ſ). Delegate those to
			// regexp; ordinary Unicode and invalid bytes retain the gate.
			for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
				if f < utf8.RuneSelf {
					return true
				}
			}
		}
	}
	for _, c := range p.clauses {
		if !clauseHit(v, c, p.fold) {
			return false
		}
	}
	return true
}

func clauseHit(v string, c clause, insensitive bool) bool {
	for _, lit := range c {
		if insensitive {
			if containsFold(v, lit) {
				return true
			}
		} else if strings.Contains(v, lit) {
			return true
		}
	}
	return false
}

// Literals are lowercase ASCII. Any Unicode cross-fold has already delegated
// to regexp, so byte comparisons cannot reject a case-insensitive real match.
func containsFold(hay, needle string) bool {
	if len(needle) == 0 {
		return true
	}
	for i := 0; i+len(needle) <= len(hay); i++ {
		first := hay[i]
		if first >= 'A' && first <= 'Z' {
			first += 'a' - 'A'
		}
		if first != needle[0] {
			continue
		}
		j := 1
		for ; j < len(needle); j++ {
			c := hay[i+j]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != needle[j] {
				break
			}
		}
		if j == len(needle) {
			return true
		}
	}
	return false
}
