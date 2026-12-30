package zeroday

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
)

// Config controls the 6-layer signature-independent (CVE-agnostic) 0day defense shield.
type Config struct {
	Enabled                   bool     `json:"enabled"`
	Mode                      string   `json:"mode"` // block | observe
	BlockParserDifferentials  bool     `json:"block_parser_differentials"`   // /..;/, X-Original-URL, method override, HPP
	BlockDeepEncodingEvasion  bool     `json:"block_deep_encoding_evasion"`  // double/triple URL/Unicode/null-byte evasion
	BlockUnsafeContentTypes   bool     `json:"block_unsafe_content_types"`   // serialized Java/XML-RPC/unexpected binary on text APIs
	BlockGadgetAndProtoChain  bool     `json:"block_gadget_and_proto_chain"` // Java/PHP/Python/.NET gadget chains, __proto__, EL/SpEL/OGNL
	EnforcePositiveJSONBounds bool     `json:"enforce_positive_json_bounds"` // max JSON nesting depth & parameter count bounds
	MaxJSONDepth              int      `json:"max_json_depth"`
	MaxParams                 int      `json:"max_params"`
	BlockEgressExploitMarkers bool     `json:"block_egress_exploit_markers"` // outbound uid=0/root:x:0:0/metadata/stack-leak kill-switch
	AutoFeedEvolution         bool     `json:"auto_feed_evolution"`          // automatically vaccinate autoevolve on 0day hit
	AllowedContentTypes       []string `json:"allowed_content_types,omitempty"`
}

// DefaultConfig returns balanced production-ready 0day defense defaults.
func DefaultConfig() Config {
	return Config{
		Enabled:                   true,
		Mode:                      "block",
		BlockParserDifferentials:  true,
		BlockDeepEncodingEvasion:  true,
		BlockUnsafeContentTypes:   true,
		BlockGadgetAndProtoChain:  true,
		EnforcePositiveJSONBounds: true,
		MaxJSONDepth:              16,
		MaxParams:                 128,
		BlockEgressExploitMarkers: true,
		AutoFeedEvolution:         true,
	}
}

// Finding represents one signature-independent 0day heuristic or structural invariant violation.
type Finding struct {
	Layer    string `json:"layer"`    // parser_diff | encoding_evasion | content_type | gadget_chain | positive_schema | egress_killswitch
	RuleID   string `json:"rule_id"`
	Severity string `json:"severity"` // HIGH | CRITICAL
	Score    int    `json:"score"`
	Reason   string `json:"reason"`
	Evidence string `json:"evidence,omitempty"`
}

// Verdict summarizes the evaluation of a request or response through the 0day shield.
type Verdict struct {
	Blocked  bool      `json:"blocked"`
	Observed bool      `json:"observed"`
	Action   string    `json:"action"` // allow | observe | block
	Score    int       `json:"score"`
	Findings []Finding `json:"findings"`
}

// Stats tracks live 0day shield telemetry.
type Stats struct {
	EvaluatedTotal int64            `json:"evaluated_total"`
	BlockedTotal   int64            `json:"blocked_total"`
	ObservedTotal  int64            `json:"observed_total"`
	ByLayer        map[string]int64 `json:"by_layer"`
}

// Shield implements signature-independent 0day defense across inbound structure,
// encoding anomalies, gadget/expression chains, positive JSON bounds, and outbound egress.
type Shield struct {
	mu      sync.RWMutex
	cfg     Config
	evalCnt atomic.Int64
	blkCnt  atomic.Int64
	obsCnt  atomic.Int64
	byLayer map[string]int64
}

var (
	// Parser differential & path confusion invariants (root cause of Spring/Tomcat/Nginx/IIS 0days)
	rePathDiff = regexp.MustCompile(`(?i)(/\.\.;/|;\.\./|/\.;/|\\\.\\|%2e%2e;|%252e%252e|%c0%ae|%e0%80%ae|%00)`)
	// Multi-layer encoding evasion (double/triple+ percent encoding of traversal/injection/control metacharacters or IIS unicode escapes)
	reDoubleEnc = regexp.MustCompile(`(?i)(%25(?:25)*(?:00|2e|2f|5c|3b|3c|3e|27|22|60|24|7c|0a|0d)|%u00(?:00|2e|2f|5c|3c|3e|27|22)|\\u00(?:00|2e|2f|5c|3c|3e|27|22).*\\u00(?:00|2e|2f|5c|3c|3e|27|22))`)
	// Universal gadget / prototype pollution / expression AST chains (CVE-agnostic across frameworks)
	reGadgetChain = regexp.MustCompile(`(?i)(__proto__|constructor\s*\[\s*['"]prototype['"]\s*\]|prototype\s*\.\s*constructor|class\s*\.\s*module\s*\.\s*classloader|java\.lang\.(runtime|processbuilder|classloader)|javax\.script\.scriptenginemanager|com\.sun\.(rowset|org\.apache)|org\.springframework\.context|org\.apache\.commons\.collections|ognlcontext|t\s*\(\s*java\.lang\.|__subclasses__|__globals__|__builtins__|__reduce__|objectinputstream|rO0AB|aced0005)`)
	// Outbound exploit-result kill-switch (RCE output / passwd / cloud metadata / system dump / private keys)
	reEgressExploit = regexp.MustCompile(`(?i)(uid=\d+\([a-z0-9_-]+\)\s+gid=\d+|root:x:0:0:root:|nt authority\\system|volume serial number is [0-9a-f]{4}-[0-9a-f]{4}|"AccessKeyId"\s*:\s*"[A-Z0-9]{16,}".*"SecretAccessKey"|BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY)`)
)

// NewShield initializes a 0day defense shield.
func NewShield(cfg Config) *Shield {
	cfg = normalizeZeroDayCfg(cfg)
	return &Shield{
		cfg:     cfg,
		byLayer: make(map[string]int64),
	}
}

func normalizeZeroDayCfg(c Config) Config {
	if c.Mode != "block" && c.Mode != "observe" {
		c.Mode = "block"
	}
	if c.MaxJSONDepth <= 0 || c.MaxJSONDepth > 128 {
		c.MaxJSONDepth = 16
	}
	if c.MaxParams <= 0 || c.MaxParams > 4096 {
		c.MaxParams = 128
	}
	return c
}

// Config returns a copy of the active 0day shield configuration.
func (s *Shield) Config() Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.AllowedContentTypes = append([]string(nil), s.cfg.AllowedContentTypes...)
	return cp
}

// SetConfig updates the 0day shield configuration at runtime.
func (s *Shield) SetConfig(c Config) Config {
	c = normalizeZeroDayCfg(c)
	s.mu.Lock()
	s.cfg = c
	s.mu.Unlock()
	return c
}

// Stats returns live per-layer 0day interception counters.
func (s *Shield) Stats() Stats {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := make(map[string]int64, len(s.byLayer))
	for k, v := range s.byLayer {
		cp[k] = v
	}
	return Stats{
		EvaluatedTotal: s.evalCnt.Load(),
		BlockedTotal:   s.blkCnt.Load(),
		ObservedTotal:  s.obsCnt.Load(),
		ByLayer:        cp,
	}
}

// EvaluateInbound inspects an HTTP request through all 5 inbound signature-independent
// 0day defense layers without relying on CVE IDs.
func (s *Shield) EvaluateInbound(req *http.Request, body []byte) Verdict {
	s.evalCnt.Add(1)
	cfg := s.Config()
	if !cfg.Enabled || req == nil {
		return Verdict{Action: "allow"}
	}

	var finds []Finding
	add := func(layer, ruleID, sev string, score int, reason, ev string) {
		finds = append(finds, Finding{
			Layer: layer, RuleID: ruleID, Severity: sev, Score: score, Reason: reason, Evidence: clipEv(ev, 96),
		})
	}

	rawURI := req.URL.RequestURI()
	wireTarget := rawURI
	if req.RequestURI != "" && req.RequestURI != rawURI {
		wireTarget = req.RequestURI + " " + rawURI
	}
	if req.URL.RawPath != "" && !strings.Contains(wireTarget, req.URL.RawPath) {
		wireTarget += " " + req.URL.RawPath
	}

	// Layer 1: Parser-Differential & Routing Override Spoofing Guard
	if cfg.BlockParserDifferentials {
		if m := rePathDiff.FindString(wireTarget); m != "" {
			add("parser_diff", "0day/path_differential", "CRITICAL", 10, "检测到路径解析差异/分号截断/空字节绕过特征（典型中间件 0day 入口）", m)
		}
		for _, hdr := range []string{"X-Original-URL", "X-Rewrite-URL"} {
			if v := strings.TrimSpace(req.Header.Get(hdr)); v != "" {
				add("parser_diff", "0day/routing_override_header", "HIGH", 8, "检测到高危路由覆写头 "+hdr+"（防认证绕过 0day）", hdr+": "+v)
			}
		}
		// HTTP Parameter Pollution: conflicting duplicate parameter keys with suspicious count
		if q := req.URL.Query(); len(q) > 0 {
			for k, vals := range q {
				if len(vals) >= 4 {
					add("parser_diff", "0day/param_pollution", "HIGH", 7, "检测到高频重复参数污染 (HPP) 企图触发前后端解析差异", k)
					break
				}
			}
		}
	}

	// Layer 2: Multi-Layer Encoding & Obfuscation Anomaly Guard
	if cfg.BlockDeepEncodingEvasion {
		if m := reDoubleEnc.FindString(wireTarget); m != "" {
			add("encoding_evasion", "0day/double_encoding", "HIGH", 8, "检测到多重百分号/Unicode 嵌套编码混淆（非正常客户端行为）", m)
		}
		if len(body) > 0 && bytes.IndexByte(body, 0x00) >= 0 {
			ct := strings.ToLower(req.Header.Get("Content-Type"))
			if strings.Contains(ct, "json") || strings.Contains(ct, "xml") || strings.Contains(ct, "x-www-form-urlencoded") || strings.Contains(ct, "text/") {
				add("encoding_evasion", "0day/null_byte_in_text_body", "CRITICAL", 9, "文本/结构化请求体包含 NUL 空字节（防解析器截断 0day）", "\\x00")
			}
		}
	}

	// Layer 3: Dangerous Content-Type / Untrusted Deserialization Gate
	if cfg.BlockUnsafeContentTypes {
		ct := strings.ToLower(strings.TrimSpace(req.Header.Get("Content-Type")))
		if strings.Contains(ct, "x-java-serialized-object") ||
			strings.Contains(ct, "x-java-object") ||
			strings.Contains(ct, "x-amf") ||
			strings.Contains(ct, "x-hessian") ||
			strings.Contains(ct, "x-php-serialized") {
			add("content_type", "0day/unsafe_serialized_mime", "CRITICAL", 10, "拦截高危反序列化 Content-Type（从协议层阻断未知反序列化 0day）", ct)
		}
		// Binary Java serialization magic header (AC ED 00 05) anywhere in raw body
		if len(body) >= 4 && bytes.Contains(body[:min(len(body), 512)], []byte{0xac, 0xed, 0x00, 0x05}) {
			add("content_type", "0day/java_binary_magic", "CRITICAL", 10, "请求体包含 Java 原生二进制序列化魔数 (0xACED0005)", "0xACED0005")
		}
	}

	// Layer 4: Universal Gadget Chain, Prototype Pollution & Expression AST Guard (CVE-Agnostic)
	if cfg.BlockGadgetAndProtoChain {
		if m := reGadgetChain.FindString(rawURI); m != "" {
			add("gadget_chain", "0day/uri_gadget_or_expr", "CRITICAL", 10, "URI 命中通用对象链 / 原型污染 / 表达式执行特征", m)
		}
		if len(body) > 0 {
			scan := body
			if len(scan) > 65536 {
				scan = scan[:65536]
			}
			if m := reGadgetChain.Find(scan); len(m) > 0 {
				add("gadget_chain", "0day/body_gadget_or_expr", "CRITICAL", 10, "请求体命中通用反序列化链 / ClassLoader / 原型污染 / 表达式特征", string(m))
			}
		}
		for hk, hvals := range req.Header {
			lh := strings.ToLower(hk)
			if lh == "cookie" || lh == "authorization" {
				continue
			}
			for _, hv := range hvals {
				if m := reGadgetChain.FindString(hv); m != "" {
					add("gadget_chain", "0day/header_gadget_or_expr", "CRITICAL", 10, "请求头 "+hk+" 命中通用表达式或对象链特征", m)
				}
			}
		}
	}

	// Layer 5: Positive Security Structural Bounds (Query Param Count + JSON Nesting Depth)
	if cfg.EnforcePositiveJSONBounds {
		if q := req.URL.Query(); len(q) > cfg.MaxParams {
			add("positive_schema", "0day/param_count_limit", "HIGH", 7, fmt.Sprintf("查询参数数量 (%d) 超过正向安全上限 (%d)", len(q), cfg.MaxParams), fmt.Sprintf("params=%d", len(q)))
		}
		if len(body) > 0 {
			ct := strings.ToLower(req.Header.Get("Content-Type"))
			trimmed := bytes.TrimSpace(body)
			if strings.Contains(ct, "json") || (len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[')) {
				if depth := measureJSONDepth(trimmed, cfg.MaxJSONDepth+1); depth > cfg.MaxJSONDepth {
					add("positive_schema", "0day/json_depth_exceeded", "HIGH", 8, fmt.Sprintf("JSON 嵌套深度超过正向安全阈值 (%d)，阻断栈溢出/解析器 0day", cfg.MaxJSONDepth), fmt.Sprintf("depth>%d", cfg.MaxJSONDepth))
				}
			}
		}
	}

	return s.finalize(cfg, finds)
}

// EvaluateOutbound executes Layer 6: Outbound Exploit-Result Kill-Switch
// (stops unknown 0day RCE output / system dump / cloud credential exfiltration).
func (s *Shield) EvaluateOutbound(body []byte) Verdict {
	cfg := s.Config()
	if !cfg.Enabled || !cfg.BlockEgressExploitMarkers || len(body) == 0 {
		return Verdict{Action: "allow"}
	}
	scan := body
	if len(scan) > 131072 {
		scan = scan[:131072]
	}
	var finds []Finding
	if m := reEgressExploit.Find(scan); len(m) > 0 {
		finds = append(finds, Finding{
			Layer:    "egress_killswitch",
			RuleID:   "0day/egress_exploit_output",
			Severity: "CRITICAL",
			Score:    10,
			Reason:   "出站阻断：响应体出现系统命令回显、系统账户文件或云凭据外泄特征（0day 后利用熔断）",
			Evidence: clipEv(string(m), 80),
		})
	}
	return s.finalize(cfg, finds)
}

func (s *Shield) finalize(cfg Config, finds []Finding) Verdict {
	if len(finds) == 0 {
		return Verdict{Action: "allow"}
	}
	totalScore := 0
	s.mu.Lock()
	for _, f := range finds {
		totalScore += f.Score
		s.byLayer[f.Layer]++
	}
	s.mu.Unlock()
	if cfg.Mode == "observe" {
		s.obsCnt.Add(1)
		return Verdict{Observed: true, Action: "observe", Score: totalScore, Findings: finds}
	}
	s.blkCnt.Add(1)
	return Verdict{Blocked: true, Action: "block", Score: totalScore, Findings: finds}
}

// measureJSONDepth computes bracket nesting depth with streaming JSON token scanning.
func measureJSONDepth(raw []byte, capDepth int) int {
	dec := json.NewDecoder(bytes.NewReader(raw))
	depth, maxDepth := 0, 0
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		if d, ok := tok.(json.Delim); ok {
			if d == '{' || d == '[' {
				depth++
				if depth > maxDepth {
					maxDepth = depth
				}
				if maxDepth >= capDepth {
					return maxDepth
				}
			} else if d == '}' || d == ']' {
				depth--
			}
		}
	}
	return maxDepth
}

func clipEv(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
