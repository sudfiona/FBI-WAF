package rules

import (
	"fmt"
	"log"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/semantic"
	"fbiwaf/internal/tx"
)

// Options tunes engine behaviour.
type Options struct {
	Paranoia          int  // 1..4, gates @paranoia-guarded rules
	InboundThreshold  int  // anomaly score needed to block a request
	OutboundThreshold int  // anomaly score needed to block a response
	Semantic          bool // run the semantic engine
	SemanticMinScore  int  // noise floor for semantic findings
	// OutboundSemanticMinScore 是响应侧语义拦截门限：只有足够确定的
	// 出站 payload 才拦（默认 8）。普通页面里的 DOM sink 只记审计。
	OutboundSemanticMinScore int
}

// Engine holds the compiled rule set.
type Engine struct {
	mu       sync.RWMutex
	rules    []*Rule
	files    []string
	opts     Options
	errs     []string
	loadedAt int64
	// disabled holds rule ids switched off from the console. The rules stay
	// parsed (so enabling is instant and the stats stay accurate) but are
	// skipped at evaluation time.
	disabled map[string]bool
}

// Stats describes the loaded rule set.
type Stats struct {
	Rules    int      `json:"rules"`
	Chained  int      `json:"chained"`
	Gated    int      `json:"gated"` // rules with a literal prefilter gate
	Disabled int      `json:"disabled"`
	Files    []string `json:"files"`
	Errors   []string `json:"errors"`
	LoadedAt int64    `json:"loaded_at"`
}

// RuleInfo is one rule as listed by the console.
type RuleInfo struct {
	ID       string `json:"id"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Phase    int    `json:"phase"`
	Vars     string `json:"vars"`
	Op       string `json:"op"`
	Arg      string `json:"arg"`
	Msg      string `json:"msg"`
	Severity string `json:"severity"`
	Tags     string `json:"tags"`
	Disabled bool   `json:"disabled"`
}

// New builds an engine with defaults.
func New(opts Options) *Engine {
	if opts.InboundThreshold <= 0 {
		opts.InboundThreshold = 5
	}
	if opts.OutboundThreshold <= 0 {
		opts.OutboundThreshold = 4
	}
	if opts.Paranoia <= 0 {
		opts.Paranoia = 1
	}
	if opts.SemanticMinScore <= 0 {
		opts.SemanticMinScore = 4
	}
	return &Engine{opts: opts, disabled: map[string]bool{}}
}

// Load parses every supplied file body in ordinal full-name order, preserving
// source order within each file, then atomically replaces the current rule set.
// File order matters for TX initialization and first disruptive actions.
func (e *Engine) Load(files map[string]string) {
	candidate, parseErrs := compileFiles(files)
	var errs []string
	for _, err := range parseErrs {
		errs = append(errs, err.Error())
	}
	e.mu.Lock()
	e.rules = candidate.rules
	e.files = candidate.files
	e.errs = errs
	e.loadedAt = nowUnix()
	e.mu.Unlock()
}

// Stats reports the loaded rule set.
// ProbeSemantic runs the semantic analyzer over one string and reports how
// many findings it produces. The console self-test uses it to prove the
// semantic layer is loaded and reacting, without sending traffic.
func (e *Engine) ProbeSemantic(text string) int {
	return len(semantic.AnalyzeText(text, nil))
}

func (e *Engine) Stats() Stats {
	e.mu.RLock()
	defer e.mu.RUnlock()
	chained := 0
	gated := 0
	disabled := 0
	for _, r := range e.rules {
		chained += len(r.Chain)
		if r.Op.lits.usable() {
			gated++
		}
		if e.disabled[ruleID(r)] {
			disabled++
		}
	}
	return Stats{
		Rules:    len(e.rules),
		Chained:  chained,
		Gated:    gated,
		Disabled: disabled,
		Files:    append([]string(nil), e.files...),
		Errors:   append([]string(nil), e.errs...),
		LoadedAt: e.loadedAt,
	}
}

// ruleID is the id action of a rule, or "file:line" when the rule carries none,
// which is exactly the id applyActions reports.
func ruleID(r *Rule) string {
	if a := findAction(r.Actions, "id"); a != nil && a.Arg != "" {
		return a.Arg
	}
	return fmt.Sprintf("%s:%d", r.File, r.Line)
}

// SetDisabled replaces the disabled-id set. Unknown ids are kept: a rule may
// arrive with the next subscription update, and the operator's intent should
// survive that.
func (e *Engine) SetDisabled(ids []string) {
	m := make(map[string]bool, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id != "" {
			m[id] = true
		}
	}
	e.mu.Lock()
	e.disabled = m
	e.mu.Unlock()
}

// DisabledIDs lists the disabled rule ids in a stable order.
func (e *Engine) DisabledIDs() []string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]string, 0, len(e.disabled))
	for id := range e.disabled {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// Items lists every loaded rule for the console, optionally filtered by a
// case-insensitive substring over id/message/vars and by file name.
func (e *Engine) Items(query, file string, limit int) []RuleInfo {
	e.mu.RLock()
	defer e.mu.RUnlock()
	q := strings.ToLower(strings.TrimSpace(query))
	out := make([]RuleInfo, 0, len(e.rules))
	for _, r := range e.rules {
		if file != "" && !strings.HasSuffix(r.File, file) {
			continue
		}
		id := ruleID(r)
		msg, sev, tags := ruleMeta(r)
		vars := varList(r.Vars)
		if q != "" && !strings.Contains(strings.ToLower(id+" "+msg+" "+vars+" "+r.Op.Arg), q) {
			continue
		}
		out = append(out, RuleInfo{
			ID: id, File: r.File, Line: r.Line, Phase: r.Phase, Vars: vars,
			Op: r.Op.Name, Arg: r.Op.Arg, Msg: msg, Severity: sev, Tags: tags,
			Disabled: e.disabled[id],
		})
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

func ruleMeta(r *Rule) (msg, sev, tags string) {
	var ts []string
	for _, a := range r.Actions {
		switch a.Name {
		case "msg":
			msg = a.Arg
		case "severity":
			sev = strings.Trim(a.Arg, "'\"")
		case "tag":
			ts = append(ts, strings.Trim(a.Arg, "'\""))
		}
	}
	return msg, sev, strings.Join(ts, ",")
}

func varList(vars []VarSpec) string {
	parts := make([]string, 0, len(vars))
	for _, v := range vars {
		s := v.Name
		if v.Param != "" {
			s += ":" + v.Param
		}
		if v.Negate {
			s = "!" + s
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, "|")
}

// Files returns the loaded rule file paths.
func (e *Engine) Files() []string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]string, len(e.files))
	copy(out, e.files)
	return out
}

// Dump lists every loaded rule as "id file:line phase vars op" for
// operator debugging (used by the probe CLI and tests).
func (e *Engine) Dump() []string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]string, 0, len(e.rules))
	for _, r := range e.rules {
		id := ""
		if a := findAction(r.Actions, "id"); a != nil {
			id = a.Arg
		}
		vars := make([]string, 0, len(r.Vars))
		for _, v := range r.Vars {
			s := v.Name
			if v.Param != "" {
				s += ":" + v.Param
			}
			if v.Negate {
				s = "!" + s
			}
			vars = append(vars, s)
		}
		out = append(out, fmt.Sprintf("%s %s:%d phase=%d vars=%s op=@%s(%s) chain=%d",
			id, r.File, r.Line, r.Phase, strings.Join(vars, "|"), r.Op.Name, r.Op.Arg, len(r.Chain)))
	}
	return out
}

// SetOptions updates tunables without reloading rules.
func (e *Engine) SetOptions(o Options) {
	if o.InboundThreshold <= 0 {
		o.InboundThreshold = 5
	}
	if o.OutboundThreshold <= 0 {
		o.OutboundThreshold = 4
	}
	if o.Paranoia <= 0 {
		o.Paranoia = 1
	}
	if o.SemanticMinScore <= 0 {
		o.SemanticMinScore = 4
	}
	e.mu.Lock()
	e.opts = o
	e.mu.Unlock()
}

func (e *Engine) options() Options {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.opts
}

// Evaluate runs every rule of the given phase against the transaction.
func (e *Engine) Evaluate(t *tx.Transaction, phase int) {
	if t.RuleEngineOff {
		return
	}
	e.mu.RLock()
	rules := e.rules
	e.mu.RUnlock()
	opts := e.options()
	disabled := e.disabledSnapshot()

	for _, r := range rules {
		if r.Phase != phase {
			continue
		}
		if disabled[ruleID(r)] {
			continue
		}
		if !e.paranoiaOK(r, opts) {
			continue
		}
		if !e.matchAndApply(t, r) {
			continue
		}
		// Finish this root (including all matched chain actions), then stop
		// before another root or the phase's anomaly-score decision runs.
		if t.RuleEngineOff {
			return
		}
		if t.Action == "deny" || t.Action == "drop" {
			return
		}
		if t.Action == "allow" {
			return
		}
	}
	e.decide(t, phase, opts)
}

// Detect runs matching rules without early deny/allow termination. Transaction
// ruleEngine=Off still stops later roots/phases. include is evaluated before a
// rule executes, allowing independently disabled modules.
// The caller owns final enforcement; actions and TX state remain local to t.
func (e *Engine) Detect(t *tx.Transaction, phase int, include func(file, tags string) bool) {
	if t.RuleEngineOff {
		return
	}
	e.mu.RLock()
	rs := append([]*Rule(nil), e.rules...)
	e.mu.RUnlock()
	opts, disabled := e.options(), e.disabledSnapshot()
	for _, r := range rs {
		_, _, tags := ruleMeta(r)
		if r.Phase != phase || disabled[ruleID(r)] || !e.paranoiaOK(r, opts) || (include != nil && !include(r.File, tags)) {
			continue
		}
		e.matchAndApply(t, r)
		if t.RuleEngineOff {
			return
		}
	}
}

func (e *Engine) disabledSnapshot() map[string]bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if len(e.disabled) == 0 {
		return nil
	}
	out := make(map[string]bool, len(e.disabled))
	for k, v := range e.disabled {
		out[k] = v
	}
	return out
}

func (e *Engine) paranoiaOK(r *Rule, opts Options) bool {
	required := 1
	for _, a := range r.Actions {
		if a.Name == "paranoia" {
			if n, err := strconv.Atoi(strings.TrimSpace(a.Arg)); err == nil {
				required = n
			}
		}
	}
	return opts.Paranoia >= required
}

// slowDebug logs per-value operator cost above the millisecond threshold.
var slowDebug = os.Getenv("FBIWAF_SLOWRULE") == "1"

// evalRule evaluates variables and records the match on the transaction.
func (e *Engine) evalRule(t *tx.Transaction, r *Rule) bool {
	if len(r.Vars) == 1 && r.Vars[0].Name == "unconditional" {
		t.Captures = nil
		return true
	}
	anyPositive := false
	for _, vs := range r.Vars {
		values := e.valuesFor(t, vs, r)
		matched, caps, val, varName := e.testValues(t, r, values, vs)
		if vs.Negate {
			if matched {
				// a negated variable that matches invalidates the rule
				return false
			}
			anyPositive = true
			continue
		}
		if matched {
			t.MatchedVar = varName
			t.MatchedVal = val
			t.Captures = caps
			return true
		}
	}
	// only negated variables present: the rule matches when none matched
	if anyPositive {
		t.Captures = nil
	}
	return anyPositive
}

func (e *Engine) testValues(t *tx.Transaction, r *Rule, values []string, vs VarSpec) (bool, []string, string, string) {
	varName := vs.Name
	if vs.Param != "" {
		varName += ":" + vs.Param
	}
	for _, v := range values {
		var t0 time.Time
		if slowDebug {
			t0 = time.Now()
		}
		m, caps := e.matchOp(r.Op, v, t)
		if slowDebug {
			if d := time.Since(t0); d > 2*time.Millisecond {
				arg := r.Op.Arg
				if len(arg) > 72 {
					arg = arg[:72]
				}
				log.Printf("[slow] gated=%v len=%d dur=%s arg=%q", r.Op.lits.usable(), len(v), d, arg)
			}
		}
		if r.Op.Negate {
			m = !m
			// A successful negation has no positive operator match to capture.
			caps = nil
		}
		if m {
			return true, caps, v, varName
		}
	}
	return false, nil, "", varName
}

// applyActions folds rule actions into the transaction.
func (e *Engine) applyActions(t *tx.Transaction, r *Rule) {
	e.applyRuleActions(t, r, true)
}

// Chain members contribute actions but form one finding and one score under
// the starter's identity. In particular, a nolog child must not add a default
// score or become the fusion detector's first (anonymous) rule ID.
func (e *Engine) applyRuleActions(t *tx.Transaction, r *Rule, record bool) {
	var msg, sev, id string
	var tags []string
	score := 0
	noScore := false
	status := 0
	ruleType := "rule"

	for _, a := range r.Actions {
		switch a.Name {
		case "id":
			id = a.Arg
		case "msg":
			msg = e.expandMacros(a.Arg, t)
		case "tag":
			tags = append(tags, e.expandMacros(a.Arg, t))
		case "severity":
			sev = strings.Trim(strings.ToUpper(a.Arg), "'\"")
		case "setvar":
			e.applySetVar(t, a.Arg)
		case "deny", "block", "drop":
			if a.Name == "drop" {
				t.Action = "drop"
			} else {
				t.Action = "deny"
			}
			if a.Arg != "" {
				if n, err := strconv.Atoi(strings.TrimPrefix(a.Arg, "status:")); err == nil {
					status = n
				}
			}
		case "pass":
			if t.Action == "" {
				t.Action = "pass"
			}
		case "allow":
			t.Action = "allow"
		case "redirect":
			t.Action = "redirect"
			t.SetTX("redirect", a.Arg)
		case "status":
			if n, err := strconv.Atoi(a.Arg); err == nil {
				status = n
			}
		case "capture":
			e.storeCaptures(t, r)
		case "ctl":
			e.applyCtl(t, a.Arg)
		case "logdata":
			t.SetTX("logdata", e.expandMacros(a.Arg, t))
		case "tag-type":
			ruleType = a.Arg
		case "noscore", "logonly":
			// 只需记录、不该计入异常分的信息类规则（版本指纹、UA 画像等）。
			// 没有它，两条 LOW 泄露规则就能把正常响应顶过 outbound_threshold。
			noScore = true
		case "t", "phase", "chain", "log", "nolog", "auditlog", "noauditlog", "ver":
			// handled elsewhere or informational
		}
	}
	if status != 0 {
		t.Status = status
	}
	if !record {
		return
	}

	// derive a numeric score from severity so anomaly scoring works without CRS.
	if noScore {
		score = 0
	} else if score == 0 {
		switch sev {
		case "CRITICAL", "2":
			score = 5
		case "ERROR", "3":
			score = 4
		case "WARNING", "4":
			score = 3
		case "NOTICE", "5":
			score = 2
		case "INFO", "6", "7":
			score = 1
		default:
			score = 3
		}
	}
	for _, tg := range tags {
		switch strings.ToLower(tg) {
		case "sqli", "sql_injection", "attack-sqli":
			ruleType = "sqli"
		case "xss", "attack-xss":
			ruleType = "xss"
		case "rce", "attack-rce":
			ruleType = "rce"
		case "lfi", "attack-lfi":
			ruleType = "lfi"
		case "scanner", "attack-scanner":
			ruleType = "scanner"
		}
	}
	if id == "" {
		id = fmt.Sprintf("%s:%d", r.File, r.Line)
	}
	f := tx.Finding{
		Phase:    r.Phase,
		RuleID:   id,
		Type:     ruleType,
		Severity: sev,
		Score:    score,
		Message:  msg,
		Variable: t.MatchedVar,
		Evidence: t.MatchedVal,
		Tags:     tags,
		File:     r.File,
	}
	t.AddFinding(f)
	t.RuleID = id
	if msg != "" {
		t.Msg = msg
	}
	if t.Action == "pass" {
		t.Action = ""
	}
}

func (e *Engine) applySetVar(t *tx.Transaction, arg string) {
	arg = e.expandMacros(arg, t)
	i := strings.IndexByte(arg, '=')
	if i < 0 {
		return
	}
	key := strings.TrimSpace(arg[:i])
	val := arg[i+1:]
	op := "="
	switch {
	case strings.HasPrefix(val, "+"):
		op = "+"
		val = val[1:]
	case strings.HasPrefix(val, "-"):
		op = "-"
		val = val[1:]
	}
	// Remove one matching wrapper, preserving quote bytes in the value itself.
	if len(val) >= 2 && (val[0] == '\'' || val[0] == '"') && val[len(val)-1] == val[0] {
		val = val[1 : len(val)-1]
	}
	short := key
	if j := strings.IndexByte(key, '.'); j >= 0 {
		short = key[j+1:]
	}
	cur := t.GetTX(short)
	switch op {
	case "+":
		a, _ := strconv.Atoi(strings.TrimSpace(cur))
		b, _ := strconv.Atoi(strings.TrimSpace(val))
		t.SetTX(short, strconv.Itoa(a+b))
	case "-":
		a, _ := strconv.Atoi(strings.TrimSpace(cur))
		b, _ := strconv.Atoi(strings.TrimSpace(val))
		t.SetTX(short, strconv.Itoa(a-b))
	default:
		if val == "!%{}" || val == "" && strings.HasPrefix(key, "!") {
			t.SetTX(short, "")
			return
		}
		t.SetTX(short, val)
	}
}

func (e *Engine) applyCtl(t *tx.Transaction, arg string) {
	pairs := strings.Split(arg, ",")
	for _, p := range pairs {
		kv := strings.SplitN(strings.TrimSpace(p), "=", 2)
		if len(kv) != 2 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(kv[0]))
		v := strings.ToLower(strings.TrimSpace(kv[1]))
		off := v == "off" || v == "0"
		switch k {
		case "ruleengine":
			if off || v == "on" || v == "1" {
				t.RuleEngineOff = off
			}
		case "requestbodyaccess":
			if off || v == "on" || v == "1" {
				t.BodyAccessOff = off
			}
		case "responsebodyaccess":
			if off || v == "on" || v == "1" {
				t.RespAccessOff = off
			}
		}
	}
}

// decide converts accumulated score into a block decision.
func (e *Engine) decide(t *tx.Transaction, phase int, opts Options) {
	// pass 只表示这一条规则不拦，不表示事务已经有结论；否则一条
	// pass+log 的泄露规则会顺手把异常分判定整体短路掉。
	if t.Action == "deny" || t.Action == "drop" || t.Action == "allow" || t.Action == "redirect" {
		return
	}
	threshold := opts.InboundThreshold
	if phase >= 3 {
		threshold = opts.OutboundThreshold
	}
	// 跨阶段累加不参与门限判定：入站只吃入站 finding，出站只吃出站 finding。
	// 这里不再优先读 tx.anomaly_score —— 它是规则集可写的 TX，而订阅规则包
	// 属于外部不可信输入，一句 setvar:tx.anomaly_score=+5 就能让入站分顶开
	// 出站门限，表现是「请求只是可疑，页面却打不开」。
	var total int
	if phase >= 3 {
		total = t.PhaseScore(3, 4)
	} else {
		total = t.PhaseScore(1, 2)
	}
	// 分方向落 TX：出站分不许记进 inbound_anomaly_score，否则运维按入站键
	// 统计误杀率时，出站拦截全被算进入站，排障方向直接反了。
	scoreKey := "inbound_anomaly_score"
	if phase >= 3 {
		scoreKey = "outbound_anomaly_score"
	}
	t.SetTX(scoreKey, strconv.Itoa(total))
	if total >= threshold {
		markScoreOnly(t)
		t.Action = "deny"
		if t.Status == 0 {
			t.Status = 403
		}
	}
}

// EvaluateSemantic runs the semantic engine over every argument.
func (e *Engine) EvaluateSemantic(t *tx.Transaction) {
	opts := e.options()
	if !opts.Semantic || t.RuleEngineOff {
		return
	}
	args := make([]semantic.Arg, 0, len(t.Args.All))
	for _, p := range t.Args.All {
		if !requestArgumentVisible(t, p) {
			continue
		}
		args = append(args, semantic.Arg{Name: p.Name, Value: p.Value, Where: p.Where})
	}
	an := semantic.Analyzer{MinScore: opts.SemanticMinScore}
	for _, f := range an.Analyze(args) {
		t.AddFinding(tx.Finding{
			Phase:    2,
			RuleID:   "semantic/" + f.Type,
			Type:     f.Type,
			Severity: f.Severity,
			Score:    f.Score,
			Message:  f.Msg,
			Variable: f.Field,
			Evidence: f.Evidence,
			Tags:     []string{"semantic", f.Type},
			File:     "semantic",
		})
	}
	if t.Action == "" && t.PhaseScore(1, 2) >= opts.InboundThreshold {
		markScoreOnly(t)
		t.Action = "deny"
		if t.Status == 0 {
			t.Status = 403
		}
	}
}

// markScoreOnly records that a block came from the accumulated anomaly score
// rather than a single matching rule, so the audit trail carries an explicit,
// machine-readable attribution instead of rule_id=null.
func markScoreOnly(t *tx.Transaction) {
	if t.RuleID == "" {
		t.RuleID = audit.ScoreOnlyRuleID
		t.ScoreOnly = true
	}
}

// EvaluateResponseSemantic inspects the upstream response body.
func (e *Engine) EvaluateResponseSemantic(t *tx.Transaction) {
	opts := e.options()
	if !opts.Semantic || t.RuleEngineOff || t.Resp == nil || t.RespAccessOff {
		return
	}
	if len(t.Resp.Body) == 0 {
		return
	}
	for _, f := range semantic.AnalyzeText(string(t.Resp.Body), t.Resp.Header) {
		t.AddFinding(tx.Finding{
			Phase:    4,
			RuleID:   "semantic/" + f.Type,
			Type:     f.Type,
			Severity: f.Severity,
			Score:    f.Score,
			Message:  f.Msg,
			Variable: "RESPONSE_BODY",
			Evidence: f.Evidence,
			Tags:     []string{"semantic", f.Type, "outbound"},
			File:     "semantic",
		})
	}
	// 出站语义以前只记账不判定，导致 outbound_threshold 对响应体内容完全失效。
	// 这里补上判定，但用独立的高门限：普通页面里的 DOM sink（2~3 分）不该拦。
	min := opts.OutboundSemanticMinScore
	if min <= 0 {
		min = 8
	}
	if t.Action == "" && t.PhaseScore(4, 4) >= min {
		t.Action = "deny"
		if t.Status == 0 {
			t.Status = http.StatusForbidden
		}
		// 记下真正把分数推过门限的那条出站 finding，否则审计里只会看到
		// 最后一条信息类规则（如 201002），无法追溯是语义拦的。
		bestID, bestScore := "", 0
		for _, f := range t.Finds {
			if f.Phase == 4 && f.Score > bestScore {
				bestScore, bestID = f.Score, f.RuleID
			}
		}
		if bestID != "" {
			t.RuleID = bestID
		}
	}
}
