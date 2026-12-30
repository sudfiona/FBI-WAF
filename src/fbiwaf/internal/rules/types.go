package rules

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Rule is one parsed SecRule with its chained children.
type Rule struct {
	ID      string
	File    string
	Line    int
	Phase   int
	Vars    []VarSpec
	Op      OpSpec
	Actions []Action
	Chain   []*Rule
	// T is the effective transform chain (after the last t:none) and TKey its key form, both
	// computed once at parse time so the hot path never re-scans actions.
	T    []string
	TKey string
}

// finalize precomputes derived fields after parsing.
func (r *Rule) finalize() {
	r.T = r.T[:0]
	for _, a := range r.Actions {
		if a.Name == "t" {
			name := strings.ToLower(a.Arg)
			if name == "none" {
				r.T = r.T[:0]
			} else {
				r.T = append(r.T, name)
			}
		}
	}
	r.TKey = strings.Join(r.T, ",")
}

// VarSpec is one collection reference such as ARGS|!ARGS:csrf_token.
type VarSpec struct {
	Name   string
	Param  string
	Negate bool
	Count  bool
}

// OpSpec is one operator invocation.
type OpSpec struct {
	Name   string
	Arg    string
	Negate bool
	// lits is a sound "must contain one of" gate evaluated before RE2 so that
	// pathological regexes never backtrack over large request bodies.
	lits         prefilter
	phrases      *phraseMatcher
	bytes        *byteRange
	byteRangeErr error
	compiledRE   *regexp.Regexp
	regexErr     error
	fileErr      error
	ipFileErr    error
	ipFile       *ipFileMatcher
}

func (op OpSpec) validationError() error {
	if !supportedOperator(op.Name) {
		return fmt.Errorf("unsupported operator @%s", op.Name)
	}
	if op.byteRangeErr != nil {
		return fmt.Errorf("invalid @validateByteRange: %v", op.byteRangeErr)
	}
	if op.regexErr != nil {
		return fmt.Errorf("invalid @%s regular expression: %v", op.Name, op.regexErr)
	}
	if op.fileErr != nil {
		return fmt.Errorf("invalid @%s phrase file: %v", op.Name, op.fileErr)
	}
	if op.ipFileErr != nil {
		return fmt.Errorf("invalid @%s IP file: %v", op.Name, op.ipFileErr)
	}
	return nil
}

// supportedOperator lists implemented, reachable lowercase dispatch names.
// Accepting a spelling here must never silently select a different operator.
func supportedOperator(name string) bool {
	switch name {
	case "unconditionalmatch", "unconditionalmatchnochain", "rx", "rxglobal",
		"pm", "pmfromfile", "pmf", "contains", "containsany", "containsstring",
		"containsword", "beginswith", "endswith", "strmatch", "streq", "eq",
		"streqcaseinsensitive", "lt", "le", "gt", "ge", "within", "ipmatch",
		"ipmatchfromfile", "validatebyterange", "validateurlencoding",
		"validateutf8encoding", "validateutf8encodinglessstrict", "detectsqli",
		"detectxss", "rsub", "nomatch":
		return true
	}
	return false
}

// prepareRegex compiles source rules without growing the request fallback cache.
// The compiled expression is immutable and shared by transaction evaluations.
func (op *OpSpec) prepareRegex() {
	if op.Name == "rx" || op.Name == "rxglobal" {
		op.compiledRE, op.regexErr = regexp.Compile(op.Arg)
	}
}

// Action is one action such as msg:'x' or setvar:tx.a=+1.
type Action struct {
	Name string
	Arg  string
}

// ParseFile parses a rule file body.
func ParseFile(name, body string) ([]*Rule, []error) {
	var out []*Rule
	var errs []error
	var last *Rule
	discardChain := false
	depth := 0
	logical, start := joinContinuations(body)
	// Reject unsupported configuration before parsing any rule or resolving
	// operator files. A partial file could otherwise run without its controls.
	if errs := validateRuleDirectives(name, logical, start); len(errs) != 0 {
		return nil, errs
	}
	defaults := make(map[int][]Action)
	for i, line := range logical {
		token := line
		if end := strings.IndexAny(token, " \t"); end >= 0 {
			token = token[:end]
		}
		if ruleCase(token, false) == "secdefaultaction" {
			if last != nil || discardChain {
				return nil, []error{fmt.Errorf("%s:%d: SecDefaultAction cannot interrupt a rule chain", name, start[i])}
			}
			actions, _ := parseDefaultActions(line[len(token):]) // validated before any operator files
			phase, _ := strconv.Atoi(findAction(actions, "phase").Arg)
			defaults[phase] = actions
			continue
		}
		r, err := parseRule(line)
		if err == nil && r != nil {
			// Validate source actions before expansion can replace block or any
			// inherited group; a default must never hide an invalid declaration.
			err = r.validationError()
		}
		if err == nil && r != nil {
			phase := 2
			if a := findAction(r.Actions, "phase"); a != nil {
				phase, _ = strconv.Atoi(a.Arg)
			}
			if last != nil {
				phase = last.Phase
			}
			r.Actions = mergeDefaultActions(defaults[phase], r.Actions, last != nil)
			r.Op.prepareFilePhrases(name)
			r.Op.prepareIPFile(name)
			err = r.validationError()
		}
		if r == nil && err != nil && discardChain {
			// A syntactically broken line cannot declare a reliable chain tail.
			// End recovery here rather than swallowing the next independent rule.
			discardChain = false
		}
		if r != nil && discardChain {
			discardChain = r.HasAction("chain")
			continue
		}
		if r != nil && err != nil {
			discardChain = r.HasAction("chain")
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s:%d: %v", name, start[i], err))
			if last != nil {
				// A broken condition invalidates its starter; never attach the
				// next independent rule to this incomplete chain.
				out = out[:len(out)-1]
				last = nil
				depth = 0
			}
			continue
		}
		r.File = name
		r.Line = start[i]
		r.finalize()
		if r.Phase == 0 {
			r.Phase = 2
		}
		if len(r.Actions) > 0 {
			if a := findAction(r.Actions, "phase"); a != nil {
				if n, err := strconv.Atoi(a.Arg); err == nil {
					r.Phase = n
				}
			}
		}
		isChainTail := false
		for _, a := range r.Actions {
			if a.Name == "chain" {
				isChainTail = true
			}
		}
		if depth > 0 && last != nil {
			r.Phase = last.Phase
			last.Chain = append(last.Chain, r)
			if !isChainTail {
				depth = 0
				last = nil
			}
			continue
		}
		out = append(out, r)
		if isChainTail {
			depth++
			last = r
		}
	}
	if last != nil {
		errs = append(errs, fmt.Errorf("%s:%d: unfinished rule chain", name, last.Line))
		out = out[:len(out)-1]
	}
	return out, errs
}

// joinContinuations folds trailing-backslash continuations into single
// logical lines and strips comments. It returns the logical lines together
// with the 1-based source line each one started on.
func joinContinuations(body string) ([]string, []int) {
	var lines []string
	var starts []int
	var buf strings.Builder
	first := 0
	flush := func(lineno int) {
		if buf.Len() == 0 {
			return
		}
		lines = append(lines, strings.TrimSpace(buf.String()))
		starts = append(starts, lineno)
		buf.Reset()
	}
	// A UTF-8 BOM is an encoding marker only at the start of the file. Some
	// bundled and Windows-authored rule files carry it before their first comment.
	for i, raw := range strings.Split(strings.TrimPrefix(body, "\ufeff"), "\n") {
		t := strings.TrimSpace(raw)
		if buf.Len() == 0 {
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			first = i + 1
		}
		if strings.HasSuffix(t, `\`) {
			buf.WriteString(strings.TrimSuffix(t, `\`))
			buf.WriteString(" ")
			continue
		}
		buf.WriteString(t)
		flush(first)
	}
	if buf.Len() > 0 {
		flush(first)
	}
	return lines, starts
}

var reSecAction = regexp.MustCompile(`(?i)^secaction\s+`)

func parseRule(line string) (*Rule, error) {
	if reSecAction.MatchString(line) {
		// SecAction "phase:1,pass,nolog,setvar:..."
		rest := strings.TrimSpace(line[len("secaction"):])
		args, _, err := scanArgs(rest)
		if err != nil {
			return ruleArityRecovery(args), err
		}
		r := &Rule{Vars: []VarSpec{{Name: "unconditional"}}, Op: OpSpec{Name: "unconditionalmatch"}}
		r.Actions = parseActions(args)
		return r, nil
	}
	rest := strings.TrimSpace(line[len("secrule"):])
	varsRaw, rest, err := scanToken(rest)
	if err != nil {
		return nil, err
	}
	opRaw, rest, err := scanToken(rest)
	if err != nil {
		return nil, err
	}
	actRaw, _, err := scanArgs(rest)
	if err != nil {
		return ruleArityRecovery(actRaw), err
	}
	r := &Rule{
		Vars:    parseVars(varsRaw),
		Op:      parseOp(opRaw),
		Actions: parseActions(actRaw),
	}
	if err := r.validationError(); err != nil {
		return r, err
	}
	return r, nil
}

// scanToken reads one whitespace-delimited token, honouring quotes and brackets.
func scanToken(s string) (string, string, error) {
	s = strings.TrimLeft(s, " \t")
	if s == "" {
		return "", "", fmt.Errorf("unexpected end of line")
	}
	var b strings.Builder
	depth := 0
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			b.WriteByte(c)
			if c == '\\' && i+1 < len(s) {
				b.WriteByte(s[i+1])
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
			b.WriteByte(c)
		case '[':
			depth++
			b.WriteByte(c)
		case ']':
			depth--
			b.WriteByte(c)
		case ' ', '\t':
			if depth == 0 {
				return b.String(), s[i:], nil
			}
			b.WriteByte(c)
		default:
			b.WriteByte(c)
		}
	}
	if quote != 0 {
		return "", "", fmt.Errorf("unterminated quote")
	}
	return b.String(), "", nil
}

// unquote strips wrapper quotes and resolves escaped separators.
func unquote(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 {
		if (s[0] == '\'' && s[len(s)-1] == '\'') || (s[0] == '"' && s[len(s)-1] == '"') {
			s = s[1 : len(s)-1]
		}
	}
	s = strings.ReplaceAll(s, "\\'", "'")
	s = strings.ReplaceAll(s, `\"`, `"`)
	return s
}

func splitTop(s string, sep byte) []string {
	var out []string
	var cur strings.Builder
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == '\\' && i+1 < len(s) {
				cur.WriteByte(c)
				cur.WriteByte(s[i+1])
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			cur.WriteByte(c)
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			cur.WriteByte(c)
			continue
		}
		if c == sep {
			out = append(out, strings.TrimSpace(cur.String()))
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	if strings.TrimSpace(cur.String()) != "" {
		out = append(out, strings.TrimSpace(cur.String()))
	}
	return out
}

func parseVars(raw string) []VarSpec {
	parts := splitTop(raw, '|')
	specs := make([]VarSpec, 0, len(parts))
	for _, p := range parts {
		if p == "" {
			continue
		}
		vs := VarSpec{}
		if strings.HasPrefix(p, "!") {
			vs.Negate = true
			p = p[1:]
		}
		if strings.HasPrefix(p, "&") {
			vs.Count = true
			p = p[1:]
		}
		if i := strings.IndexByte(p, ':'); i >= 0 {
			vs.Name = strings.ToUpper(strings.TrimSpace(p[:i]))
			vs.Param = unquote(p[i+1:])
		} else {
			vs.Name = strings.ToUpper(strings.TrimSpace(p))
		}
		specs = append(specs, vs)
	}
	return specs
}

func parseOp(raw string) OpSpec {
	if op, ok := parseByteRangeOp(raw); ok {
		return op
	}
	if op, ok := parsePhraseOp(raw); ok {
		return op
	}
	op := OpSpec{}
	raw = strings.TrimSpace(raw)
	raw = unquote(raw)
	if strings.HasPrefix(raw, "!") {
		op.Negate = true
		raw = raw[1:]
	}
	if strings.HasPrefix(raw, "@") {
		i := strings.IndexByte(raw, ' ')
		if i < 0 {
			op.Name = strings.ToLower(raw[1:])
			op.lits = opPrefilter(op.Name, "")
			op.prepareRegex()
			return op
		}
		op.Name = strings.ToLower(raw[1:i])
		op.Arg = unquote(strings.TrimSpace(raw[i+1:]))
		op.lits = opPrefilter(op.Name, op.Arg)
		op.prepareRegex()
		return op
	}
	// bare regular expression form
	op.Name = "rx"
	op.Arg = unquote(raw)
	if op.Arg == "" {
		op.Name = "unconditionalmatch"
	}
	op.lits = opPrefilter(op.Name, op.Arg)
	op.prepareRegex()
	return op
}

func parseActions(raw string) []Action {
	if raw == "" {
		return nil
	}
	raw = strings.TrimSpace(raw)
	if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		raw = raw[1 : len(raw)-1]
	} else {
		raw = unquote(raw)
	}
	parts := splitTop(raw, ',')
	acts := make([]Action, 0, len(parts))
	for _, p := range parts {
		if p == "" {
			continue
		}
		i := strings.IndexByte(p, ':')
		if i < 0 {
			acts = append(acts, Action{Name: strings.ToLower(strings.TrimSpace(p))})
			continue
		}
		acts = append(acts, Action{
			Name: strings.ToLower(strings.TrimSpace(p[:i])),
			Arg:  unquote(p[i+1:]),
		})
	}
	return acts
}

func findAction(list []Action, name string) *Action {
	for i := range list {
		if list[i].Name == name {
			return &list[i]
		}
	}
	return nil
}

// HasAction reports whether the rule carries the named action.
func (r *Rule) HasAction(name string) bool { return findAction(r.Actions, name) != nil }

// Transforms returns the t: transformations in declaration order.
func (r *Rule) Transforms() []string {
	return r.T
}
