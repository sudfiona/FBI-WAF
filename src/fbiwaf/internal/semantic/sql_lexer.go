package semantic

import (
	"strings"
	"unicode"
)

// SQLTokenKind identifies a lexical token class in the SQL state-machine tokenizer.
type SQLTokenKind string

const (
	SQLTokKeyword  SQLTokenKind = "KEYWORD"
	SQLTokIdent    SQLTokenKind = "IDENT"
	SQLTokNumber   SQLTokenKind = "NUMBER"
	SQLTokString   SQLTokenKind = "STRING"
	SQLTokOperator SQLTokenKind = "OP"
	SQLTokLParen   SQLTokenKind = "LPAREN"
	SQLTokRParen   SQLTokenKind = "RPAREN"
	SQLTokSemi     SQLTokenKind = "SEMI"
	SQLTokComma    SQLTokenKind = "COMMA"
	SQLTokComment  SQLTokenKind = "COMMENT"
)

// SQLToken is one emitted lexical unit from the single-pass SQL lexer.
type SQLToken struct {
	Kind  SQLTokenKind `json:"kind"`
	Value string       `json:"value"`
}

// SQLASTReport summarizes lexical/AST structural evaluation for diagnostics and scoring.
type SQLASTReport struct {
	Tokens      []SQLToken `json:"tokens"`
	Score       int        `json:"score"`
	Reasons     []string   `json:"reasons"`
	HasObfusc   bool       `json:"has_obfuscation"`
	IsLikelyFP  bool       `json:"is_likely_benign_prose"`
}

var sqlLexKeywords = map[string]bool{
	"select": true, "union": true, "all": true, "from": true, "where": true,
	"and": true, "or": true, "not": true, "order": true, "group": true, "by": true,
	"having": true, "insert": true, "into": true, "values": true, "update": true,
	"set": true, "delete": true, "drop": true, "alter": true, "create": true,
	"truncate": true, "exec": true, "execute": true, "declare": true, "waitfor": true,
	"delay": true, "case": true, "when": true, "then": true, "else": true, "end": true,
	"like": true, "rlike": true, "regexp": true, "between": true, "exists": true,
	"limit": true, "offset": true, "outfile": true, "dumpfile": true,
}

var sqlDangerFuncs = map[string]int{
	"sleep":        9,
	"benchmark":    9,
	"pg_sleep":     9,
	"extractvalue": 8,
	"updatexml":    8,
	"load_file":    8,
	"char":         3,
	"concat":       3,
	"group_concat": 5,
	"version":      4,
	"database":     4,
	"schema":       4,
	"user":         3,
	"substr":       3,
	"substring":    3,
	"ascii":        3,
	"hex":          3,
	"unhex":        4,
	"convert":      3,
	"cast":         2,
}

// TokenizeSQL performs single-pass SQL lexical scanning, unwrapping MySQL
// versioned comments (/*!50000 ... */) and stripping ordinary /* ... */ comments
// so obfuscated grammar sequences become structurally visible.
func TokenizeSQL(raw string) ([]SQLToken, bool) {
	s := decodeAll(raw)
	n := len(s)
	var out []SQLToken
	hasObfusc := false

	const maxTokens = 128
	for i := 0; i < n && len(out) < maxTokens; {
		c := s[i]
		// Skip whitespace
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f' {
			i++
			continue
		}
		// Inline block comment /* ... */ or MySQL versioned /*!50000 ... */
		if c == '/' && i+1 < n && s[i+1] == '*' {
			hasObfusc = true
			if i+2 < n && s[i+2] == '!' {
				// Unwrap MySQL conditional comment: skip /*! and optional 5-digit version
				j := i + 3
				for j < n && j < i+8 && s[j] >= '0' && s[j] <= '9' {
					j++
				}
				i = j
				continue
			}
			end := strings.Index(s[i+2:], "*/")
			if end < 0 {
				out = append(out, SQLToken{Kind: SQLTokComment, Value: "/*"})
				break
			}
			i = i + 2 + end + 2
			continue
		}
		// Closing */ left from unwrapped /*! ... */
		if c == '*' && i+1 < n && s[i+1] == '/' {
			i += 2
			continue
		}
		// Line comments: -- or #
		if (c == '-' && i+1 < n && s[i+1] == '-') || c == '#' {
			out = append(out, SQLToken{Kind: SQLTokComment, Value: s[i:min(n, i+2)]})
			break
		}
		// Quoted strings (single, double, backtick)
		if c == '\'' || c == '"' || c == '`' {
			quote := c
			j := i + 1
			for j < n {
				if s[j] == '\\' && j+1 < n {
					j += 2
					continue
				}
				if s[j] == quote {
					if j+1 < n && s[j+1] == quote {
						j += 2 // escaped doubled quote
						continue
					}
					j++
					break
				}
				j++
			}
			out = append(out, SQLToken{Kind: SQLTokString, Value: s[i:j]})
			i = j
			continue
		}
		// Hex literals 0x... or decimal numbers
		if c >= '0' && c <= '9' {
			j := i + 1
			if c == '0' && j < n && (s[j] == 'x' || s[j] == 'X') {
				j++
				for j < n && isHexByte(s[j]) {
					j++
				}
			} else {
				for j < n && ((s[j] >= '0' && s[j] <= '9') || s[j] == '.') {
					j++
				}
			}
			out = append(out, SQLToken{Kind: SQLTokNumber, Value: strings.ToLower(s[i:j])})
			i = j
			continue
		}
		// Identifiers and keywords
		if isIdentStart(c) {
			j := i + 1
			for j < n && isIdentCont(s[j]) {
				j++
			}
			word := strings.ToLower(s[i:j])
			kind := SQLTokIdent
			if sqlLexKeywords[word] {
				kind = SQLTokKeyword
			}
			out = append(out, SQLToken{Kind: kind, Value: word})
			i = j
			continue
		}
		// Delimiters and operators
		switch c {
		case '(':
			out = append(out, SQLToken{Kind: SQLTokLParen, Value: "("})
			i++
		case ')':
			out = append(out, SQLToken{Kind: SQLTokRParen, Value: ")"})
			i++
		case ';':
			out = append(out, SQLToken{Kind: SQLTokSemi, Value: ";"})
			i++
		case ',':
			out = append(out, SQLToken{Kind: SQLTokComma, Value: ","})
			i++
		default:
			if strings.ContainsRune("=<>!+-*/%&|^~", rune(c)) {
				j := i + 1
				if j < n && strings.ContainsRune("=<>|&!", rune(s[j])) {
					j++
				}
				out = append(out, SQLToken{Kind: SQLTokOperator, Value: s[i:j]})
				i = j
			} else {
				i++
			}
		}
	}
	return out, hasObfusc
}

// AnalyzeSQLAST evaluates SQL grammar trees over the tokenized stream while
// rejecting natural-language false positives.
func AnalyzeSQLAST(raw string) SQLASTReport {
	toks, obf := TokenizeSQL(raw)
	rep := SQLASTReport{Tokens: toks, HasObfusc: obf}
	if len(toks) < 2 {
		return rep
	}
	add := func(n int, reason string) {
		rep.Score += n
		rep.Reasons = append(rep.Reasons, reason)
	}

	// Count structural SQL grammar features vs plain prose words
	structuralHits := 0
	for i := 0; i < len(toks); i++ {
		tk := toks[i]

		// 1) UNION [ALL] SELECT across any comment/whitespace obfuscation
		if tk.Kind == SQLTokKeyword && tk.Value == "union" {
			next := i + 1
			if next < len(toks) && toks[next].Kind == SQLTokKeyword && toks[next].Value == "all" {
				next++
			}
			if next < len(toks) && toks[next].Kind == SQLTokKeyword && toks[next].Value == "select" {
				add(9, "AST: UNION SELECT query")
				structuralHits++
			}
		}

		// 2) Stacked query: SEMI followed by DML/DDL keyword
		if tk.Kind == SQLTokSemi && i+1 < len(toks) && toks[i+1].Kind == SQLTokKeyword {
			switch toks[i+1].Value {
			case "select", "insert", "update", "delete", "drop", "alter", "create", "truncate", "exec", "execute", "declare":
				add(9, "AST: stacked SQL statement")
				structuralHits++
			}
		}

		// 3) Boolean predicate injection: (OR|AND) followed by comparison / tautology
		if tk.Kind == SQLTokKeyword && (tk.Value == "or" || tk.Value == "and") {
			// Skip optional opening parens: OR (((1=1)))
			p := i + 1
			for p < len(toks) && toks[p].Kind == SQLTokLParen {
				p++
			}
			if p+2 < len(toks) && toks[p+1].Kind == SQLTokOperator && isCompOp(toks[p+1].Value) {
				lhs, op, rhs := toks[p], toks[p+1].Value, toks[p+2]
				if (lhs.Kind == SQLTokNumber || lhs.Kind == SQLTokString) && lhs.Kind == rhs.Kind {
					if op == "=" && lhs.Value == rhs.Value {
						add(8, "AST: boolean tautology predicate")
						structuralHits++
					} else if op == "!=" || op == "<>" || op == "<" || op == ">" {
						add(7, "AST: boolean comparison predicate")
						structuralHits++
					}
				}
			}
		}

		// 4) ORDER BY <number> (column enumeration)
		if tk.Kind == SQLTokKeyword && tk.Value == "order" && i+2 < len(toks) &&
			toks[i+1].Kind == SQLTokKeyword && toks[i+1].Value == "by" &&
			toks[i+2].Kind == SQLTokNumber {
			add(6, "AST: ORDER BY ordinal")
			structuralHits++
		}

		// 5) SQL dangerous function call: ident/keyword + '('
		if (tk.Kind == SQLTokIdent || tk.Kind == SQLTokKeyword) && i+1 < len(toks) && toks[i+1].Kind == SQLTokLParen {
			if pts, ok := sqlDangerFuncs[tk.Value]; ok {
				add(pts, "AST: SQL function "+tk.Value+"()")
				if pts >= 5 {
					structuralHits++
				}
			}
		}

		// 6) SELECT <col/star/func> ... FROM <ident> (require SQL syntax, not English prose)
		if tk.Kind == SQLTokKeyword && tk.Value == "select" && i+2 < len(toks) {
			hasFrom := false
			hasSQLTarget := toks[i+1].Value == "*" || toks[i+1].Kind == SQLTokNumber ||
				(i+2 < len(toks) && toks[i+2].Kind == SQLTokLParen) ||
				(i+2 < len(toks) && toks[i+2].Kind == SQLTokComma)
			for j := i + 2; j < len(toks) && j < i+12; j++ {
				if toks[j].Kind == SQLTokKeyword && toks[j].Value == "from" && j+1 < len(toks) {
					hasFrom = true
					if strings.Contains(toks[j+1].Value, "information_schema") || strings.Contains(toks[j+1].Value, "sqlite_master") || strings.Contains(toks[j+1].Value, "pg_") {
						hasSQLTarget = true
					}
					break
				}
			}
			if hasFrom && hasSQLTarget {
				add(7, "AST: SELECT ... FROM expression")
				structuralHits++
			}
		}
	}

	if obf && structuralHits > 0 {
		add(2, "AST: inline SQL comment obfuscation")
	}
	if structuralHits == 0 && rep.Score < 5 {
		rep.IsLikelyFP = true
	}
	if rep.Score > 10 {
		rep.Score = 10
	}
	return rep
}

func isCompOp(op string) bool {
	return op == "=" || op == "!=" || op == "<>" || op == "<" || op == ">" || op == "<=" || op == ">="
}

func isHexByte(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func isIdentStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '@' || c == '$'
}

func isIdentCont(c byte) bool {
	return isIdentStart(c) || (c >= '0' && c <= '9') || c == '.'
}

// isPlainNaturalProse helps prevent false positives on ordinary English/Chinese
// sentences containing SQL words without any SQL syntax markers.
func isPlainNaturalProse(raw string) bool {
	hasQuoteOrOp := strings.ContainsAny(raw, "'\"`;=()<>/*#")
	if hasQuoteOrOp {
		return false
	}
	nonASCII := 0
	for _, r := range raw {
		if r > unicode.MaxASCII {
			nonASCII++
		}
	}
	return nonASCII >= 2 || strings.Count(raw, " ") >= 4
}
