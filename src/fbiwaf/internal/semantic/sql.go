package semantic

import (
	"regexp"
	"strings"
)

// SQL injection: scored structural analysis instead of a single signature.
var (
	reSQLQuoteOr = regexp.MustCompile(`('|"|` + "`" + `)\s*(or|and)\s+('|"|` + "`" + `)?\s*[0-9a-z_]+('|"|` + "`" + `)?\s*(=|like|>|<)`)
	reSQLTaut    = regexp.MustCompile(`\b(or|and)\b[\s(]*(\d+)[\s)]*=[\s(]*(\d+)\b`)
	reSQLIdent   = regexp.MustCompile(`\b(or|and)\b\s+[` + "`" + `"']\w{1,32}[` + "`" + `"']\s*=\s*[` + "`" + `"']?\w{1,32}[` + "`" + `"']?`)
	reSQLOrder   = regexp.MustCompile(`\border\s+by\s+\d+`)
	reSQLUnion   = regexp.MustCompile(`\bunion\b\s+(all\s+)?\bselect\b`)
	reSQLSelect  = regexp.MustCompile(`\bselect\b\s+.*\bfrom\b`)
	reSQLStack   = regexp.MustCompile(`;\s*(select|insert|update|delete|drop|create|alter|truncate|grant|exec|declare)\b`)
	reSQLSleep   = regexp.MustCompile(`\b(sleep|benchmark|pg_sleep|waitfor\s+delay|dbms_pipe|utl_inaddr|utl_http)\s*\(`)
	reSQLErr     = regexp.MustCompile(`\b(extractvalue|updatexml|load_file|into\s+(out|dump)file|xp_cmdshell|sp_executesql|information_schema|sys\.objects|sqlite_master|openrowset|opendatasource)\b`)
	reSQLNum     = regexp.MustCompile(`\b\d+\s*=\s*\d+\b`)
	reSQLChar    = regexp.MustCompile(`\b(char|chr|ascii|substring|substr|concat|group_concat|version|database|user)\s*\(`)
	reSQLHex     = regexp.MustCompile(`\b0x[0-9a-f]{6,}\b`)
)

type sqlToken struct {
	word  string
	score int
	why   string
}

var sqlKeywords = []sqlToken{
	{"union", 2, "UNION"},
	{"select", 2, "SELECT"},
	{"insert", 1, "INSERT"},
	{"update", 1, "UPDATE"},
	{"delete", 2, "DELETE"},
	{"drop", 3, "DROP"},
	{"truncate", 3, "TRUNCATE"},
	{"information_schema", 5, "INFORMATION_SCHEMA"},
	{"sleep", 5, "SLEEP()"},
	{"benchmark", 5, "BENCHMARK()"},
	{"pg_sleep", 5, "PG_SLEEP()"},
	{"waitfor", 4, "WAITFOR DELAY"},
	{"extractvalue", 5, "EXTRACTVALUE()"},
	{"updatexml", 5, "UPDATEXML()"},
	{"load_file", 5, "LOAD_FILE()"},
	{"outfile", 5, "INTO OUTFILE"},
	{"xp_cmdshell", 6, "XP_CMDSHELL"},
	{"having", 1, "HAVING"},
	{"procedure", 2, "PROCEDURE"},
	{"into", 1, "INTO"},
	{"exec", 2, "EXEC"},
	{"declare", 2, "DECLARE"},
	{"shutdown", 3, "SHUTDOWN"},
	{"grant", 2, "GRANT"},
	{"sqlite_master", 5, "SQLITE_MASTER"},
	{"sys.objects", 5, "SYS.OBJECTS"},
}

// SQLi scores one candidate string and returns findings above the noise floor.
func SQLi(raw string) []Finding {
	if len(raw) < 3 {
		return nil
	}
	s := normalize(raw)
	score := 0
	var why []string
	add := func(n int, reason string) {
		score += n
		why = append(why, reason)
	}

	if reSQLUnion.MatchString(s) {
		add(8, "UNION SELECT clause")
	}
	if reSQLSelect.MatchString(s) {
		add(4, "SELECT ... FROM clause")
	}
	if reSQLQuoteOr.MatchString(s) {
		add(8, "quoted boolean injection")
	}
	if tautology(s) {
		add(6, "tautology 1=1")
	}
	if reSQLIdent.MatchString(s) {
		add(8, "quoted identifier tautology")
	}
	if reSQLOrder.MatchString(s) {
		add(4, "ORDER BY ordinal")
	}
	if reSQLStack.MatchString(s) {
		add(9, "stacked query")
	}
	if reSQLSleep.MatchString(s) {
		add(9, "time-based function")
	}
	if reSQLErr.MatchString(s) {
		add(8, "error/outfile primitive")
	}
	if reSQLChar.MatchString(s) {
		add(3, "SQL function call")
	}
	if reSQLHex.MatchString(s) {
		add(3, "hex literal")
		if hexSQLKeywords(s) {
			add(9, "hex-encoded SQL keywords")
		}
	}
	if reSQLNum.MatchString(s) && (strings.Contains(s, " or ") || strings.Contains(s, " and ")) {
		add(4, "numeric boolean expression")
	}

	words := strings.Fields(s)
	kwHits := 0
	for _, t := range sqlKeywords {
		for _, w := range words {
			if w == t.word || strings.HasPrefix(w, t.word+"(") {
				score += t.score
				why = append(why, t.why)
				kwHits++
				break
			}
		}
	}
	// comment terminator after a quote is a strong injection tell
	if regexp.MustCompile(`['"\)]\s*(--|#|/\*)`).MatchString(s) {
		add(4, "quote followed by comment")
	}
	if kwHits >= 4 && reSQLNum.MatchString(s) {
		add(2, "keyword density")
	}
	// Merge state-machine SQL Lexical/AST analysis (catches comment-obfuscated
	// grammar like /*!50000UNION*/ and suppresses natural-language false positives).
	astRep := AnalyzeSQLAST(raw)
	if astRep.Score > score {
		score = astRep.Score
		why = append(why, astRep.Reasons...)
	} else if len(astRep.Reasons) > 0 && astRep.Score >= 5 {
		why = append(why, astRep.Reasons...)
	}
	if astRep.IsLikelyFP && isPlainNaturalProse(raw) && score < 8 {
		return nil
	}
	if score < 4 {
		return nil
	}
	if score > 10 {
		score = 10
	}
	return []Finding{{
		Type:     "sqli",
		Severity: severityOf(score),
		Score:    score,
		Msg:      "SQL injection: " + strings.Join(dedup(why), ", "),
		Evidence: clip(raw, 256),
	}}
}

func dedup(in []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

// tautology reports whether s contains "or N=N" style tautologies
// (Go's RE2 has no backreferences, so the comparison is done here).
func tautology(s string) bool {
	for _, m := range reSQLTaut.FindAllStringSubmatch(s, -1) {
		if len(m) == 4 && m[2] == m[3] {
			return true
		}
	}
	return false
}

// hexSQLKeywords decodes 0x-prefixed hex runs and looks for SQL keywords
// inside, catching payloads like 0x53454c454354 (SELECT) or 0x756e696f6e.
func hexSQLKeywords(s string) bool {
	for _, m := range reSQLHex.FindAllString(s, 8) {
		h := m[2:]
		if len(h)%2 != 0 {
			continue
		}
		var b strings.Builder
		for i := 0; i+1 < len(h); i += 2 {
			v, ok := parseBase(h[i:i+2], 16)
			if !ok || v == 0 || v > 0x7e || v < 0x20 {
				b.Reset()
				break
			}
			b.WriteByte(byte(v))
		}
		dec := strings.ToLower(b.String())
		if dec == "" {
			continue
		}
		for _, kw := range []string{"select", "union", "insert", "update", "delete", "drop", "sleep", "from", "where", "or 1=1", "passwd"} {
			if strings.Contains(dec, kw) {
				return true
			}
		}
	}
	return false
}
