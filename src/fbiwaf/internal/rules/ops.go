package rules

import (
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"fbiwaf/internal/semantic"
	"fbiwaf/internal/tx"
)

var (
	reCacheMu sync.RWMutex
	reCache   = map[string]*regexp.Regexp{}
)

func compileRE(pattern string, flags string) (*regexp.Regexp, error) {
	key := flags + "\x00" + pattern
	reCacheMu.RLock()
	re, ok := reCache[key]
	reCacheMu.RUnlock()
	if ok {
		return re, nil
	}
	p := pattern
	if strings.Contains(flags, "i") {
		p = "(?i)" + p
	}
	if strings.Contains(flags, "s") {
		p = "(?s)" + p
	}
	if strings.Contains(flags, "m") {
		p = "(?m)" + p
	}
	re, err := regexp.Compile(p)
	if err != nil {
		return nil, err
	}
	reCacheMu.Lock()
	if len(reCache) < 20000 {
		reCache[key] = re
	}
	reCacheMu.Unlock()
	return re, nil
}

// matchOp evaluates the operator against one value.
func (e *Engine) matchOp(op OpSpec, val string, t *tx.Transaction) (bool, []string) {
	switch op.Name {
	case "unconditionalmatch", "":
		return true, nil
	case "rx", "rxglobal":
		if !op.lits.hit(val) {
			return false, nil
		}
		re := op.compiledRE
		if re == nil {
			var err error
			re, err = compileRE(op.Arg, "")
			if err != nil {
				return false, nil
			}
		}
		m := re.FindStringSubmatchIndex(clipRegexInput(val))
		if m == nil {
			return false, nil
		}
		return true, extractCaptures(val, m)
	case "pm":
		matcher := op.phrases
		if matcher == nil {
			matcher = compilePhrases(op.Arg)
		}
		return matcher.match(val), nil
	case "pmfromfile", "pmf":
		return op.phrases != nil && op.phrases.match(val), nil
	case "contains":
		return strings.Contains(val, e.expandMacros(op.Arg, t)), nil
	case "containsany":
		return strings.ContainsAny(val, op.Arg), nil
	case "containsstring":
		return strings.Contains(val, op.Arg), nil
	case "containsword":
		return containsWord(val, e.expandMacros(op.Arg, t)), nil
	case "beginswith":
		return strings.HasPrefix(val, e.expandMacros(op.Arg, t)), nil
	case "endswith":
		return strings.HasSuffix(val, e.expandMacros(op.Arg, t)), nil
	case "strmatch":
		// Like contains, strmatch searches for exact bytes after target expansion.
		// Wildcard and regexp syntax have no special meaning here.
		return strings.Contains(val, e.expandMacros(op.Arg, t)), nil
	case "streq":
		// String equality is byte-exact after runtime target expansion.
		// Numeric conversion belongs to the separate eq operator.
		return val == e.expandMacros(op.Arg, t), nil
	case "eq":
		return ruleEqInteger(val) == ruleEqInteger(e.expandMacros(op.Arg, t)), nil
	case "streqcaseinsensitive":
		return strings.EqualFold(val, op.Arg), nil
	case "lt", "le", "gt", "ge":
		a := ruleOrderedInteger(val)
		b := ruleOrderedInteger(e.expandMacros(op.Arg, t))
		switch op.Name {
		case "lt":
			return a < b, nil
		case "le":
			return a <= b, nil
		case "gt":
			return a > b, nil
		}
		return a >= b, nil
	case "within":
		// The input is the needle; the expanded target is the haystack.
		// Contains preserves exact bytes and also matches an empty input.
		return strings.Contains(e.expandMacros(op.Arg, t), val), nil
	case "ipmatch":
		return ipMatch(val, op.Arg), nil
	case "ipmatchfromfile":
		return op.ipFile != nil && op.ipFile.match(val), nil
	case "validatebyterange":
		if op.bytes != nil {
			return op.bytes.outside(val), nil
		}
		return hasIoOutOfRange(val, op.Arg), nil
	case "validateurlencoding":
		return strings.Contains(val, "%") && !validURLEncoding(val), nil
	case "validateutf8encoding":
		return containsInvalidUTF8(val), nil
	case "validateutf8encodinglessstrict":
		return containsInvalidUTF8(val), nil
	case "unconditionalmatchnochain":
		return true, nil
	case "detectsqli", "detectxss":
		hits := semantic.SQLi(val)
		if op.Name == "detectxss" {
			hits = semantic.XSS(val)
		}
		if len(hits) == 0 {
			return false, nil
		}
		return true, []string{strconv.Itoa(hits[0].Score), hits[0].Msg}
	case "rsub":
		parts := splitTop(op.Arg, '/')
		if len(parts) < 3 {
			return false, nil
		}
		re, err := compileRE(parts[0], parts[1])
		if err != nil {
			return false, nil
		}
		out := re.ReplaceAllString(val, parts[2])
		return out != val, []string{out}
	case "nomatch":
		return false, nil
	}
	// Source rules reject unknown names before publication. Manually constructed
	// operators must not reinterpret an unknown name as a substring predicate.
	return false, nil
}

func extractCaptures(val string, idx []int) []string {
	var caps []string
	// Slot 0 is the entire first match; slots 1..9 are subexpressions.
	// Never enumerate later matches over the unbounded original input.
	for i := 0; i+1 < len(idx) && len(caps) < 10; i += 2 {
		if idx[i] < 0 {
			caps = append(caps, "")
			continue
		}
		caps = append(caps, val[idx[i]:idx[i+1]])
	}
	return caps
}

func ipMatch(val, list string) bool {
	ip := net.ParseIP(strings.TrimSpace(val))
	if ip == nil {
		return false
	}
	for _, item := range strings.Fields(strings.ReplaceAll(list, ",", " ")) {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if strings.Contains(item, "/") {
			if _, cidr, err := net.ParseCIDR(item); err == nil && cidr.Contains(ip) {
				return true
			}
			continue
		}
		if strings.Contains(item, "-") {
			parts := strings.SplitN(item, "-", 2)
			a := net.ParseIP(strings.TrimSpace(parts[0]))
			b := net.ParseIP(strings.TrimSpace(parts[1]))
			if a != nil && b != nil && bytesCompare(ip, a) >= 0 && bytesCompare(ip, b) <= 0 {
				return true
			}
			continue
		}
		if other := net.ParseIP(item); other != nil && other.Equal(ip) {
			return true
		}
	}
	return false
}

func bytesCompare(a, b net.IP) int {
	aa := a.To16()
	bb := b.To16()
	for i := 0; i < len(aa) && i < len(bb); i++ {
		if aa[i] < bb[i] {
			return -1
		}
		if aa[i] > bb[i] {
			return 1
		}
	}
	return 0
}

func hasIoOutOfRange(val, list string) bool {
	table, err := compileByteRange(list)
	return err == nil && table.outside(val)
}

func validURLEncoding(v string) bool {
	for i := 0; i < len(v); i++ {
		if v[i] != '%' {
			continue
		}
		if i+2 >= len(v) {
			return false
		}
		if _, err := strconv.ParseUint(v[i+1:i+3], 16, 8); err != nil {
			return false
		}
		i += 2
	}
	return true
}

func containsInvalidUTF8(v string) bool {
	for i := 0; i < len(v); {
		r, size := utf8.DecodeRuneInString(v[i:])
		if r == utf8.RuneError && size == 1 {
			return true
		}
		i += size
	}
	return false
}
