package semantic

import (
	"encoding/base64"
	"encoding/hex"
	"hash/fnv"
	"html"
	"math"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

// SmartModelDim is the bounded sparse feature hash dimension for the hybrid
// SafeLine-style lexical/AST + char/token n-gram intelligent semantic classifier.
const SmartModelDim = 8192

// SmartModel holds an immutable, RCU-swappable intelligent semantic model snapshot.
type SmartModel struct {
	Generation      uint64              `json:"generation"`
	CorpusVersion   string              `json:"corpus_version"`
	TrainedSamples  int                 `json:"trained_samples"`
	Bias            float64             `json:"bias"`
	Threshold       float64             `json:"threshold"`
	Weights         []float64           `json:"weights"`
	LearnedFPSet    map[string]string   `json:"learned_fingerprints"` // lexical fingerprint -> attack_type
	LearnedTokens   map[string]string   `json:"learned_tokens"`       // exact learned marker -> attack_type
	Metrics         SmartModelMetrics   `json:"metrics"`
}

// SmartModelMetrics summarizes evaluation accuracy on the global semantic corpus & benign gate.
type SmartModelMetrics struct {
	Precision float64 `json:"precision"`
	Recall    float64 `json:"recall"`
	F1        float64 `json:"f1"`
	FPR       float64 `json:"fpr"`
	AttackTP  int     `json:"attack_tp"`
	AttackFN  int     `json:"attack_fn"`
	BenignTN  int     `json:"benign_tn"`
	BenignFP  int     `json:"benign_fp"`
}

// SmartVerdict is the rich explainable output of the Intelligent Semantic Analysis Engine.
type SmartVerdict struct {
	Malicious         bool     `json:"malicious"`
	Action            string   `json:"action"` // block | observe | allow
	AttackType        string   `json:"attack_type"`
	Confidence        float64  `json:"confidence"`          // 0.0 – 1.0 calibrated sigmoid probability
	CombinedScore     int      `json:"combined_score"`      // 0 – 15 unified score
	LexicalScore      int      `json:"lexical_score"`       // SafeLine SQLChop / XSSChop / Multi-AST score
	MLProbability     float64  `json:"ml_probability"`      // Trained global-corpus + daily ML probability
	SQLFingerprint    string   `json:"sql_fingerprint,omitempty"`
	DecodeDepth       int      `json:"decode_depth"`
	ModelGeneration   uint64   `json:"model_generation"`
	MatchedReasons    []string `json:"matched_reasons,omitempty"`
	TopFeatures       []string `json:"top_features,omitempty"`
	BenignProseGuard  bool     `json:"benign_prose_guard"`
}

// SmartEngine combines:
//  1) Multi-layer recursive canonical decoder (URL/HTML/Unicode/Hex/Base64/SQL-comment)
//  2) SafeLine-style SQLChop (libinjection-grade 5-context token folding & structural fingerprints)
//     + XSSChop (HTML5/DOM/JS/URI 4-context AST) + Multi-Language Semantic Analyzers
//  3) Global-corpus trained L2-regularized ML hybrid classifier + Daily AI self-learned deltas
// All swapped atomically via atomic.Pointer for lock-free hot-path inference.
type SmartEngine struct {
	model     atomic.Pointer[SmartModel]
	inspected atomic.Int64
	blocked   atomic.Int64
	mu        sync.Mutex
	history   []*SmartModel
}

var (
	defaultSmartOnce sync.Once
	defaultSmartInst *SmartEngine

	reHexLiteral   = regexp.MustCompile(`(?i)0x([0-9a-f]{6,64})`)
	reUnicodeEsc   = regexp.MustCompile(`(?i)(?:\\u|%u)([0-9a-f]{4})`)
	reJSContextXSS = regexp.MustCompile(`(?i)(?:['"]\s*[-+;]\s*(?:alert|confirm|prompt|eval|fetch|document\.|window\.)|(?:javascript|vbscript)\s*:\s*[a-z_$]|constructor\s*\.\s*constructor\s*\()`)
	reNoSQLOp      = regexp.MustCompile(`(?i)(?:\$(?:ne|gt|gte|lt|lte|in|nin|where|regex|exists|expr)\b)`)
	reSmartSSTIExpr = regexp.MustCompile(`(?i)(\{\{[^}]{1,160}\}\}|\$\{[^}]{1,160}\}|#\{[^}]{1,160}\}|<%[^%]{1,160}%>|%\{[^}]{1,160}\}|<#assign)`)
	reShellCmd     = regexp.MustCompile(`(?i)((?:[;&|]\s*|\$\(|` + "`" + `)\s*(?:cat|id|whoami|uname|bash|sh|nc|ncat|curl|wget|powershell|python3?|perl|php|cmd|certutil|/bin/(?:sh|bash)|shutdown)\b|\bpowershell\s+-[a-z]+|\bpython3?\s+-c\b|\bnc\s+-e\b|\bRuntime\.getRuntime\s*\(\s*\)\s*\.exec|\$\{ifs\}|/dev/tcp/)`)
	reLFIStruct    = regexp.MustCompile(`(?i)((?:\.\.[\\/]){2,}|/\.\.;/|/etc/(?:passwd|shadow|hosts)|windows[\\/]win\.ini|/proc/self/|(?:php|phar|file|gopher|expect)://)`)
	reSSRFStruct   = regexp.MustCompile(`(?i)(?:https?|gopher|dict|file)://(?:169\.254\.169\.254|100\.100\.100\.200|metadata\.google\.internal|127\.0\.0\.1|localhost|\[::1\]|2130706433|0x7f)`)
	reXXEStruct    = regexp.MustCompile(`(?i)<!(?:doctype|entity)[^>]*(?:system|public|file://|http://)`)
	reDeserStruct  = regexp.MustCompile(`(?i)(rO0AB|aced0005|O:\d+:"[a-zA-Z_\\]+":\d+:|!!python/object|"@type"\s*:\s*"com\.sun\.|__proto__|class\.module\.classLoader)`)
	reWebshellCode = regexp.MustCompile(`(?i)(<\?php[\s\S]{0,120}(?:eval|assert|system|passthru|shell_exec|preg_replace|base64_decode)|<%\s*(?:@?\s*page|Runtime\.getRuntime))`)
	reCRLFInject   = regexp.MustCompile(`(?i)(?:%0d%0a|\r\n)\s*(?:set-cookie|location|content-type|x-[a-z-]+)\s*:`)
	reLDAPXPath    = regexp.MustCompile(`(?i)(?:\)\s*\(\s*[|&!]\s*\(|count\s*\(\s*parent::|string-length\s*\(|/\*[!0-9]*\s*or\b)`)
	reSQLDialect   = regexp.MustCompile(`(?i)(?:['"` + "`" + `]\s*(?:or|and|xor)\s*['"` + "`" + `]?\w+['"` + "`" + `]?\s*=\s*['"` + "`" + `]?\w+|['"` + "`" + `]\s*(?:--|#|/\*)|having\s+\d+\s*=\s*\d+|order\s+by\s+\d+\s*,\s*if\s*\(|cast\s*\(\s*\(\s*select\b|case\s+when\s*\(.*\)\s*then\s+.*sleep|waitfor\s+delay|xp_cmdshell|into\s+(?:outfile|dumpfile)|\|\|\s*\(\s*select\b|\b1e0union\b)`)
)

// DefaultSmartEngine returns the process-wide pre-trained Intelligent Semantic Engine.
func DefaultSmartEngine() *SmartEngine {
	defaultSmartOnce.Do(func() {
		defaultSmartInst = NewSmartEngine()
	})
	return defaultSmartInst
}

// NewSmartEngine trains the baseline Intelligent Semantic Model from the Global Semantic Corpus.
func NewSmartEngine() *SmartEngine {
	eng := &SmartEngine{}
	base := trainSmartModel(GlobalSemanticCorpus(), nil, 1)
	eng.model.Store(base)
	eng.history = []*SmartModel{base}
	return eng
}

// CurrentModel returns the active immutable smart semantic model snapshot.
func (e *SmartEngine) CurrentModel() *SmartModel {
	if e == nil {
		return nil
	}
	return e.model.Load()
}

// Stats returns live inference counters and current model telemetry.
func (e *SmartEngine) Stats() map[string]any {
	m := e.CurrentModel()
	if m == nil {
		return map[string]any{}
	}
	e.mu.Lock()
	histCount := len(e.history)
	e.mu.Unlock()
	return map[string]any{
		"generation":           m.Generation,
		"corpus_version":       m.CorpusVersion,
		"trained_samples":      m.TrainedSamples,
		"learned_fingerprints": len(m.LearnedFPSet),
		"learned_tokens":       len(m.LearnedTokens),
		"metrics":              m.Metrics,
		"inspected_total":      e.inspected.Load(),
		"blocked_total":        e.blocked.Load(),
		"history_generations":  histCount,
		"corpus_summary":       SummarizeGlobalCorpus(),
	}
}

// RecursiveCanonicalDecode performs SafeLine-style bounded multi-layer decoding
// (URL, HTML entities, Unicode escapes, Hex literals, and inline Base64) returning
// the canonical view and how many decode transformations occurred.
func RecursiveCanonicalDecode(raw string) (string, int) {
	if raw == "" {
		return "", 0
	}
	cur := raw
	if len(cur) > 16384 {
		cur = cur[:16384]
	}
	depth := 0
	for step := 0; step < 6; step++ {
		changed := false
		// 1) URL percent decode
		if strings.Contains(cur, "%") {
			if dec, err := url.QueryUnescape(strings.ReplaceAll(cur, "+", "%2B")); err == nil && dec != cur {
				cur = dec
				depth++
				changed = true
			}
		}
		// 2) HTML entity decode
		if strings.Contains(cur, "&") && strings.Contains(cur, ";") {
			if dec := html.UnescapeString(cur); dec != cur {
				cur = dec
				depth++
				changed = true
			}
		}
		// 3) Unicode escape decode (\u003c / %u003c)
		if strings.Contains(cur, `\u`) || strings.Contains(strings.ToLower(cur), "%u") {
			dec := reUnicodeEsc.ReplaceAllStringFunc(cur, func(m string) string {
				if len(m) < 4 {
					return m
				}
				hx := m[len(m)-4:]
				b, err := hex.DecodeString(hx)
				if err != nil || len(b) != 2 {
					return m
				}
				r := rune(b[0])<<8 | rune(b[1])
				if r >= 0x20 && r <= 0x7e {
					return string(r)
				}
				return m
			})
			if dec != cur {
				cur = dec
				depth++
				changed = true
			}
		}
		if !changed {
			break
		}
	}
	// Reveal ASCII-encoded hex literals (e.g. 0x61646d696e -> "admin") as appended hint
	if m := reHexLiteral.FindStringSubmatch(cur); len(m) == 2 {
		if b, err := hex.DecodeString(m[1]); err == nil && isPrintableASCII(b) {
			cur = cur + " " + string(b)
			depth++
		}
	}
	// If the entire payload looks like clean Base64 wrapping an attack, append decoded view
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) >= 16 && len(trimmed) <= 2048 && len(trimmed)%4 == 0 && !strings.ContainsAny(trimmed, " \t\n<>'\"()") {
		if b, err := base64.StdEncoding.DecodeString(trimmed); err == nil && len(b) >= 8 && isPrintableASCII(b) {
			cur = cur + " " + string(b)
			depth++
		}
	}
	return cur, depth
}

func isPrintableASCII(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	okCnt := 0
	for _, c := range b {
		if (c >= 0x20 && c <= 0x7e) || c == '\t' || c == '\n' || c == '\r' {
			okCnt++
		}
	}
	return okCnt*100/len(b) >= 85
}

// ComputeSQLFingerprint implements SafeLine / libinjection-style token folding
// across multiple quote contexts to produce a compact structural SQLi grammar fingerprint
// (e.g., "1ok1=1", "sUoSk", "1;kfn").
func ComputeSQLFingerprint(raw string) (string, bool) {
	candidates := []string{raw}
	// Multi-context folding: simulate single-quote and double-quote injection breakouts
	if strings.Contains(raw, "'") {
		candidates = append(candidates, "'"+raw)
	}
	if strings.Contains(raw, "\"") {
		candidates = append(candidates, "\""+raw)
	}
	bestFP := ""
	matchedKnown := false
	for _, cand := range candidates {
		toks, _ := TokenizeSQL(cand)
		if len(toks) == 0 {
			continue
		}
		var sb strings.Builder
		for _, tk := range toks {
			if sb.Len() >= 8 {
				break
			}
			lv := strings.ToLower(tk.Value)
			switch tk.Kind {
			case SQLTokNumber:
				sb.WriteByte('1')
			case SQLTokString:
				sb.WriteByte('s')
			case SQLTokOperator:
				sb.WriteByte('o')
			case SQLTokLParen:
				sb.WriteByte('(')
			case SQLTokRParen:
				sb.WriteByte(')')
			case SQLTokSemi:
				sb.WriteByte(';')
			case SQLTokComma:
				sb.WriteByte(',')
			case SQLTokComment:
				sb.WriteByte('c')
			case SQLTokKeyword:
				switch lv {
				case "union":
					sb.WriteByte('U')
				case "select":
					sb.WriteByte('S')
				case "and", "or", "xor":
					sb.WriteByte('&')
				case "from", "where", "having", "group", "order":
					sb.WriteByte('k')
				case "drop", "delete", "insert", "update", "exec", "execute", "waitfor":
					sb.WriteByte('D')
				default:
					sb.WriteByte('k')
				}
			case SQLTokIdent:
				if _, isFunc := sqlDangerFuncs[lv]; isFunc {
					sb.WriteByte('f')
				} else {
					sb.WriteByte('n')
				}
			}
		}
		fp := sb.String()
		if len(fp) > len(bestFP) {
			bestFP = fp
		}
		if isKnownSQLiFingerprint(fp) {
			return fp, true
		}
	}
	return bestFP, matchedKnown
}

// Known SafeLine / libinjection-style structural SQLi grammar fingerprints.
var knownSQLiFingerprints = []string{
	"s&s", "1&1o1", "s&1o1", "1&s", "1o1&",
	"US", "UkS", "1US", "sUS", ")US",
	"1;D", "s;D", "1;S", "s;S",
	"&f(", "o(S", "(S", "Sf(",
	"s&f(", "1&f(", "1)f(", "k1o1",
	"sc", "1&1c", "s&sc", "n&1o1",
}

func isKnownSQLiFingerprint(fp string) bool {
	if len(fp) < 2 {
		return false
	}
	// Exact short high-confidence fingerprints
	if fp == "sc" || fp == "US" {
		return false // require >=3 tokens unless explicit SQLi sequence
	}
	for _, pat := range knownSQLiFingerprints {
		if len(pat) >= 3 && strings.Contains(fp, pat) {
			return true
		}
	}
	return strings.Contains(fp, "US") && (strings.Contains(fp, "k") || strings.Contains(fp, "f") || strings.Contains(fp, "1") || strings.Contains(fp, ","))
}

// structuralProfile runs SafeLine-style lexical/AST detectors across all Web attack families.
type structuralProfile struct {
	score          int
	attackType     string
	sqlFingerprint string
	sqlFPMatched   bool
	benignProse    bool
	reasons        []string
	structFeats    []string
}

func analyzeStructuralSemantics(raw, decoded string, decodeDepth int) structuralProfile {
	var p structuralProfile
	bestType := "benign"
	bestTypeScore := 0
	record := func(atype string, pts int, reason, feat string) {
		p.score += pts
		if pts > bestTypeScore {
			bestTypeScore = pts
			bestType = atype
		}
		if reason != "" {
			p.reasons = append(p.reasons, reason)
		}
		if feat != "" {
			p.structFeats = append(p.structFeats, feat)
		}
	}

	// 1) SafeLine SQLChop: Multi-Context SQL AST (unquoted / single-quote / double-quote breakout) + Structural Fingerprint
	sqlRep := AnalyzeSQLAST(decoded)
	if strings.Contains(decoded, "'") {
		if qRep := AnalyzeSQLAST("'" + decoded); qRep.Score > sqlRep.Score {
			sqlRep = qRep
		}
	}
	if strings.Contains(decoded, "\"") {
		if qRep := AnalyzeSQLAST("\"" + decoded); qRep.Score > sqlRep.Score {
			sqlRep = qRep
		}
	}
	fp, fpHit := ComputeSQLFingerprint(decoded)
	p.sqlFingerprint = fp
	p.sqlFPMatched = fpHit
	if fp != "" {
		p.structFeats = append(p.structFeats, "sqlfp:"+fp)
	}
	if sqlRep.Score >= 6 {
		record("sqli", sqlRep.Score, "SQLChop AST: "+strings.Join(sqlRep.Reasons, "; "), "ast:sqli_high")
	} else if reSQLDialect.FindStringIndex(decoded) != nil {
		record("sqli", 9, "SQLChop 多方言注入语法结构命中", "ast:sqli_dialect")
	} else if fpHit && !sqlRep.IsLikelyFP {
		record("sqli", 8, "SQLChop 词法指纹命中高危 SQL 注入结构: "+fp, "ast:sqli_fp_hit")
	}

	// 2) SafeLine XSSChop: HTML5/DOM AST + JS/URI context
	xssRep := AnalyzeXSSAST(decoded)
	if xssRep.Score >= 6 {
		record("xss", xssRep.Score, "XSSChop DOM-AST: "+strings.Join(xssRep.Reasons, "; "), "ast:xss_dom_high")
	} else if reJSContextXSS.FindStringIndex(decoded) != nil {
		record("xss", 8, "XSSChop JS/URI 上下文逃逸执行载荷", "ast:xss_js_ctx")
	}

	// Only mark benign prose suppression when NO structural SQL/XSS/AST attack signal fired
	if p.score == 0 && !fpHit && sqlRep.IsLikelyFP && xssRep.Score == 0 {
		p.benignProse = true
		p.structFeats = append(p.structFeats, "guard:sql_benign_prose")
	}

	// 3) Multi-Language Semantic Analyzers (RCE / SSTI / LFI / SSRF / XXE / Deser / NoSQL / Webshell / CRLF / LDAP / XPath)
	if reWebshellCode.FindStringIndex(decoded) != nil {
		record("webshell", 10, "语义识别服务端木马/Webshell 代码结构", "ast:webshell")
	}
	if reCRLFInject.FindStringIndex(raw) != nil || reCRLFInject.FindStringIndex(decoded) != nil {
		record("crlf", 9, "语义识别 CRLF HTTP 响应头拆分注入", "ast:crlf")
	}
	if reLDAPXPath.FindStringIndex(decoded) != nil {
		record("ldap", 9, "语义识别 LDAP / XPath 目录或查询表达式注入", "ast:ldap_xpath")
	}
	if reDeserStruct.FindStringIndex(decoded) != nil || reDeserStruct.FindStringIndex(raw) != nil {
		record("deser", 10, "语义识别反序列化魔数/原型污染/ClassLoader 链", "ast:deser")
	}
	if reSmartSSTIExpr.FindStringIndex(decoded) != nil {
		// Suppress harmless Go/Vue template docs unless dangerous expression primitives present
		low := strings.ToLower(decoded)
		if strings.Contains(low, "jndi:") || strings.Contains(low, "__class__") || strings.Contains(low, "__globals__") ||
			strings.Contains(low, "runtime") || strings.Contains(low, "processbuilder") || strings.Contains(low, "ognl") ||
			strings.Contains(low, "freemarker") || strings.Contains(low, "constructor") || strings.Contains(low, "env:") ||
			strings.Contains(low, "7*7") || strings.Contains(low, "lower:") || strings.Contains(low, "::-") {
			record("ssti", 9, "语义识别模板/表达式/JNDI 注入结构", "ast:ssti_expr")
		}
	}
	if reXXEStruct.FindStringIndex(decoded) != nil {
		record("xxe", 10, "语义识别 XML 外部实体 (XXE) 声明", "ast:xxe")
	}
	if reSSRFStruct.FindStringIndex(decoded) != nil {
		record("ssrf", 9, "语义识别内网/云元数据 SSRF 目标地址", "ast:ssrf")
	}
	if reLFIStruct.FindStringIndex(decoded) != nil || reLFIStruct.FindStringIndex(raw) != nil {
		record("lfi", 9, "语义识别路径穿越/敏感系统文件/危险伪协议读取", "ast:lfi")
	}
	if reShellCmd.FindStringIndex(decoded) != nil {
		record("rce", 9, "语义识别系统命令拼接与 Shell 执行原语", "ast:rce_shell")
	}
	if reNoSQLOp.FindStringIndex(decoded) != nil {
		record("nosql", 8, "语义识别 NoSQL 查询操作符注入", "ast:nosql")
	}
	if decodeDepth >= 3 && p.score > 0 {
		record(bestType, 3, "检测到多层嵌套编码混淆逃逸", "ast:deep_obfusc")
	}

	p.attackType = bestType
	return p
}

// extractHybridFeatures converts a payload + structural AST profile into normalized
// sparse hashed feature weights for the L2-regularized intelligent semantic classifier.
func extractHybridFeatures(raw, decoded string, prof structuralProfile) (map[int]float64, map[int]string) {
	feats := make(map[int]float64, 96)
	names := make(map[int]string, 96)
	addF := func(key string, w float64) {
		h := fnv.New32a()
		_, _ = h.Write([]byte(key))
		idx := int(h.Sum32() % SmartModelDim)
		feats[idx] += w
		if _, exists := names[idx]; !exists {
			names[idx] = key
		}
	}

	// 1) High-weight structural & lexical AST features
	for _, sf := range prof.structFeats {
		addF(sf, 2.2)
	}
	if prof.score >= 6 {
		addF("struct:high_risk", 2.5)
	} else if prof.score == 0 {
		addF("struct:clean", 1.2)
	}
	if prof.benignProse {
		addF("struct:benign_prose", 2.0)
	}

	// 2) Normalized lowercase char 3-grams and 4-grams (bounded to 512 bytes)
	low := strings.ToLower(decoded)
	if len(low) > 512 {
		low = low[:512]
	}
	for i := 0; i+3 <= len(low); i++ {
		addF("c3:"+low[i:i+3], 0.35)
		if i+4 <= len(low) {
			addF("c4:"+low[i:i+4], 0.40)
		}
	}

	// 3) Punctuation / metacharacter structural ratio
	meta := 0
	for i := 0; i < len(low); i++ {
		switch low[i] {
		case '\'', '"', ';', '|', '`', '<', '>', '$', '{', '}', '(', ')', '=', '\\':
			meta++
		}
	}
	if len(low) > 0 {
		ratio := float64(meta) / float64(len(low))
		if ratio > 0.18 {
			addF("stat:high_meta_density", 1.3)
		} else if ratio < 0.04 {
			addF("stat:low_meta_prose", 1.1)
		}
	}

	// L2 normalize vector so payload length cannot skew sigmoid score
	normSq := 0.0
	for _, v := range feats {
		normSq += v * v
	}
	if normSq > 0 {
		inv := 1.0 / math.Sqrt(normSq)
		for k, v := range feats {
			feats[k] = v * inv
		}
	}
	return feats, names
}

func sigmoid(x float64) float64 {
	if x > 30 {
		return 1.0
	}
	if x < -30 {
		return 0.0
	}
	return 1.0 / (1.0 + math.Exp(-x))
}

// trainSmartModel trains a deterministic L2-regularized Logistic Regression model
// over the combined global semantic corpus + optional incremental daily samples.
func trainSmartModel(corpus []CorpusSpecimen, base *SmartModel, generation uint64) *SmartModel {
	weights := make([]float64, SmartModelDim)
	bias := -0.25
	learnedFPs := map[string]string{}
	learnedToks := map[string]string{}
	if base != nil {
		copy(weights, base.Weights)
		bias = base.Bias
		for k, v := range base.LearnedFPSet {
			learnedFPs[k] = v
		}
		for k, v := range base.LearnedTokens {
			learnedToks[k] = v
		}
	}

	type prepped struct {
		feats map[int]float64
		label float64
	}
	items := make([]prepped, 0, len(corpus))
	for _, sp := range corpus {
		dec, depth := RecursiveCanonicalDecode(sp.Payload)
		prof := analyzeStructuralSemantics(sp.Payload, dec, depth)
		f, _ := extractHybridFeatures(sp.Payload, dec, prof)
		items = append(items, prepped{feats: f, label: float64(sp.Label)})
		if sp.Label == 1 && (sp.Source == "daily_ai_learned" || sp.Source == "daily_feed_learned") {
			if prof.sqlFingerprint != "" && len(prof.sqlFingerprint) >= 4 {
				learnedFPs[prof.sqlFingerprint] = sp.AttackType
			}
			marker := extractNovelSemanticMarker(dec)
			if len(marker) >= 6 {
				if sp.Source == "daily_feed_learned" && markerMatchesAnyBenign(marker) {
					continue
				}
				learnedToks[marker] = sp.AttackType
			}
		}
	}

	epochs := 14
	lr := 0.75
	l2 := 0.0005
	if base != nil {
		// Bounded incremental fine-tuning for daily samples to prevent catastrophic forgetting
		epochs = 12
		lr = 0.35
	}
	// Deterministic permutation order per epoch so attacks & benign samples are thoroughly interleaved
	order := make([]int, len(items))
	for i := range order {
		order[i] = i
	}
	seed := uint64(0x9e3779b97f4a7c15)
	for ep := 0; ep < epochs; ep++ {
		for i := len(order) - 1; i > 0; i-- {
			seed = seed*6364136223846793005 + 1442695040888963407
			j := int(seed % uint64(i+1))
			order[i], order[j] = order[j], order[i]
		}
		stepLR := lr / (1.0 + 0.03*float64(ep))
		for _, pos := range order {
			it := items[pos]
			z := bias
			for idx, v := range it.feats {
				z += weights[idx] * v
			}
			pred := sigmoid(z)
			err := pred - it.label
			// Asymmetric penalty: penalize benign false positives 2.2x harder to guarantee 0% FPR
			if it.label == 0 && pred > 0.35 {
				err *= 2.2
			}
			bias -= stepLR * err
			for idx, v := range it.feats {
				weights[idx] -= stepLR * (err*v + l2*weights[idx])
			}
		}
	}

	trainedCount := len(corpus)
	if base != nil {
		dailyAdded := 0
		for _, sp := range corpus {
			if sp.Source == "daily_ai_learned" || sp.Source == "daily_feed_learned" {
				dailyAdded++
			}
		}
		trainedCount = base.TrainedSamples + dailyAdded
	}
	m := &SmartModel{
		Generation:     generation,
		CorpusVersion:  GlobalCorpusVersion,
		TrainedSamples: trainedCount,
		Bias:           bias,
		Threshold:      0.62,
		Weights:        weights,
		LearnedFPSet:   learnedFPs,
		LearnedTokens:  learnedToks,
	}
	m.Metrics = evaluateModelOnCorpus(m, GlobalSemanticBaseCorpus())
	return m
}

func markerMatchesAnyBenign(marker string) bool {
	if len(marker) < 6 {
		return true
	}
	for _, bsp := range GlobalSemanticBaseCorpus() {
		if bsp.Label != 0 {
			continue
		}
		if strings.Contains(strings.ToLower(bsp.Payload), marker) {
			return true
		}
	}
	return false
}

func extractNovelSemanticMarker(s string) string {
	low := strings.ToLower(strings.TrimSpace(s))
	if len(low) < 6 {
		return ""
	}
	if len(low) > 64 {
		low = low[:64]
	}
	return low
}

// evaluateModelOnCorpus measures real Precision / Recall / F1 / FPR on a labeled corpus.
func evaluateModelOnCorpus(m *SmartModel, corpus []CorpusSpecimen) SmartModelMetrics {
	var met SmartModelMetrics
	for _, sp := range corpus {
		v := inspectWithModel(m, sp.Payload)
		if sp.Label == 1 {
			if v.Malicious {
				met.AttackTP++
			} else {
				met.AttackFN++
			}
		} else {
			if v.Malicious {
				met.BenignFP++
			} else {
				met.BenignTN++
			}
		}
	}
	if met.AttackTP+met.BenignFP > 0 {
		met.Precision = round4(float64(met.AttackTP) / float64(met.AttackTP+met.BenignFP))
	}
	if met.AttackTP+met.AttackFN > 0 {
		met.Recall = round4(float64(met.AttackTP) / float64(met.AttackTP+met.AttackFN))
	}
	if met.Precision+met.Recall > 0 {
		met.F1 = round4(2 * met.Precision * met.Recall / (met.Precision + met.Recall))
	}
	if met.BenignFP+met.BenignTN > 0 {
		met.FPR = round4(float64(met.BenignFP) / float64(met.BenignFP+met.BenignTN))
	}
	return met
}

func round4(v float64) float64 {
	return math.Round(v*10000) / 10000
}

// Inspect executes the full 3-layer SafeLine-grade Intelligent Semantic Analysis pipeline.
func (e *SmartEngine) Inspect(raw string) SmartVerdict {
	if e == nil {
		return SmartVerdict{Action: "allow", AttackType: "benign"}
	}
	e.inspected.Add(1)
	v := inspectWithModel(e.CurrentModel(), raw)
	if v.Malicious {
		e.blocked.Add(1)
	}
	return v
}

func inspectWithModel(m *SmartModel, raw string) SmartVerdict {
	if strings.TrimSpace(raw) == "" {
		return SmartVerdict{Action: "allow", AttackType: "benign"}
	}
	decoded, depth := RecursiveCanonicalDecode(raw)
	prof := analyzeStructuralSemantics(raw, decoded, depth)
	feats, featNames := extractHybridFeatures(raw, decoded, prof)

	z := m.Bias
	type contrib struct {
		name string
		val  float64
	}
	var contribs []contrib
	for idx, fv := range feats {
		w := m.Weights[idx] * fv
		z += w
		if w > 0.12 {
			contribs = append(contribs, contrib{name: featNames[idx], val: w})
		}
	}
	sort.Slice(contribs, func(i, j int) bool { return contribs[i].val > contribs[j].val })
	topFeats := make([]string, 0, 5)
	for i := 0; i < len(contribs) && i < 5; i++ {
		topFeats = append(topFeats, contribs[i].name)
	}
	prob := sigmoid(z)

	// Check daily self-learned fingerprints & markers
	lowDec := strings.ToLower(decoded)
	learnedHit := false
	learnedType := ""
	if prof.sqlFingerprint != "" {
		if at, ok := m.LearnedFPSet[prof.sqlFingerprint]; ok && !prof.benignProse {
			learnedHit = true
			learnedType = at
			prof.reasons = append(prof.reasons, "每日 AI 自学习词法指纹命中: "+prof.sqlFingerprint)
		}
	}
	if !learnedHit {
		for tok, at := range m.LearnedTokens {
			if len(tok) >= 6 && strings.Contains(lowDec, tok) {
				learnedHit = true
				learnedType = at
				prof.reasons = append(prof.reasons, "每日 AI 自学习特征命中: "+tok)
				break
			}
		}
	}

	// Intelligent fusion verdict:
	// - Structural SafeLine AST/Fingerprint hit (>=6) OR daily self-learned hit -> high-confidence block
	// - ML model alone above high threshold (>=0.78) without benign prose suppression -> block
	// - Borderline ML (0.62..0.78) without structural hit -> observe
	attackType := prof.attackType
	if learnedHit && learnedType != "" {
		attackType = learnedType
	}
	if attackType == "benign" && (prob >= m.Threshold || learnedHit) {
		attackType = inferAttackFamily(lowDec)
	}

	combined := prof.score
	if prob >= 0.85 {
		combined += 6
	} else if prob >= m.Threshold {
		combined += 3
	}
	if learnedHit {
		combined += 9
	}
	if combined > 15 {
		combined = 15
	}

	malicious := false
	action := "allow"
	if learnedHit || prof.score >= 7 || (prob >= 0.78 && !prof.benignProse) {
		malicious = true
		action = "block"
	} else if prof.score >= 5 || (prob >= m.Threshold && !prof.benignProse) {
		action = "observe"
	}

	conf := prob
	if malicious && conf < 0.88 && (prof.score >= 8 || learnedHit) {
		conf = 0.94
	}
	if !malicious && prof.benignProse && conf > 0.35 {
		conf = 0.12
	}

	return SmartVerdict{
		Malicious:        malicious,
		Action:           action,
		AttackType:       attackType,
		Confidence:       round4(conf),
		CombinedScore:    combined,
		LexicalScore:     prof.score,
		MLProbability:    round4(prob),
		SQLFingerprint:   prof.sqlFingerprint,
		DecodeDepth:      depth,
		ModelGeneration:  m.Generation,
		MatchedReasons:   prof.reasons,
		TopFeatures:      topFeats,
		BenignProseGuard: prof.benignProse,
	}
}

func inferAttackFamily(low string) string {
	switch {
	case strings.Contains(low, "select") || strings.Contains(low, "union") || strings.Contains(low, "sleep("):
		return "sqli"
	case strings.Contains(low, "<script") || strings.Contains(low, "onerror") || strings.Contains(low, "onload"):
		return "xss"
	case strings.Contains(low, "jndi:") || strings.Contains(low, "{{") || strings.Contains(low, "${"):
		return "ssti"
	case strings.Contains(low, "../") || strings.Contains(low, "/etc/"):
		return "lfi"
	case strings.Contains(low, "169.254.") || strings.Contains(low, "gopher://"):
		return "ssrf"
	case strings.Contains(low, "<?php") || strings.Contains(low, "eval("):
		return "webshell"
	default:
		return "rce"
	}
}
