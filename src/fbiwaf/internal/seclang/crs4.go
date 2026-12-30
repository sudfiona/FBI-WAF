package seclang

import (
	"regexp"
	"strings"
	"sync"
)

// CRSFamily models one canonical OWASP Core Rule Set 4.x rule family
// internalized into FBI-WAF's unified detection and scoring kernel.
type CRSFamily struct {
	ID            string `json:"id"`             // e.g. "920", "941", "942"
	File          string `json:"file"`           // canonical CRS 4.x conf filename
	Name          string `json:"name"`           // human-readable Chinese/English name
	Phase         string `json:"phase"`          // inbound | outbound | blocking
	MinParanoia   int    `json:"min_paranoia"`   // 1..4
	DefaultWeight int    `json:"default_weight"` // CRS CRITICAL=5 / ERROR=4 / WARNING=3
	CompatLevel   string `json:"compat_level"`   // L1_NATIVE | L2_SEMANTIC_MAPPED
	Description   string `json:"description"`
	Enabled       bool   `json:"enabled"`
}

// CRS4Policy controls OWASP CRS 4.x paranoia, anomaly thresholds, and scoring mode.
type CRS4Policy struct {
	Version           string `json:"version"`
	EnforcementMode   string `json:"enforcement_mode"` // fusion_hybrid | strict_crs_anomaly
	ParanoiaLevel     int    `json:"paranoia_level"`   // 1..4
	InboundThreshold  int    `json:"inbound_threshold"`
	OutboundThreshold int    `json:"outbound_threshold"`
	SamplingPercent   int    `json:"sampling_percent"` // 1..100
}

// CRS4Catalog manages the 19 canonical OWASP CRS 4.x rule families and policy.
type CRS4Catalog struct {
	mu       sync.RWMutex
	policy   CRS4Policy
	families map[string]*CRSFamily
	order    []string
}

// NewCRS4Catalog returns the full canonical OWASP CRS 4.x catalog.
func NewCRS4Catalog() *CRS4Catalog {
	c := &CRS4Catalog{
		policy: CRS4Policy{
			Version:           "FBI-WAF 核心规则引擎 v2.3",
			EnforcementMode:   "fusion_hybrid",
			ParanoiaLevel:     1,
			InboundThreshold:  5,
			OutboundThreshold: 4,
			SamplingPercent:   100,
		},
		families: make(map[string]*CRSFamily, 24),
	}
	for _, fam := range builtinCRS4Families() {
		cp := fam
		c.families[cp.ID] = &cp
		c.order = append(c.order, cp.ID)
	}
	return c
}

// Snapshot returns the current CRS 4.x policy and all 19 rule families.
func (c *CRS4Catalog) Snapshot() (CRS4Policy, []CRSFamily) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]CRSFamily, 0, len(c.order))
	for _, id := range c.order {
		out = append(out, *c.families[id])
	}
	return c.policy, out
}

// UpdatePolicy validates and applies paranoia level, thresholds, and family toggles.
func (c *CRS4Catalog) UpdatePolicy(p CRS4Policy, toggles map[string]bool) CRS4Policy {
	c.mu.Lock()
	defer c.mu.Unlock()
	if p.ParanoiaLevel >= 1 && p.ParanoiaLevel <= 4 {
		c.policy.ParanoiaLevel = p.ParanoiaLevel
	}
	if p.InboundThreshold > 0 && p.InboundThreshold <= 100 {
		c.policy.InboundThreshold = p.InboundThreshold
	}
	if p.OutboundThreshold > 0 && p.OutboundThreshold <= 100 {
		c.policy.OutboundThreshold = p.OutboundThreshold
	}
	if p.SamplingPercent >= 1 && p.SamplingPercent <= 100 {
		c.policy.SamplingPercent = p.SamplingPercent
	}
	switch strings.ToLower(strings.TrimSpace(p.EnforcementMode)) {
	case "fusion_hybrid", "strict_crs_anomaly":
		c.policy.EnforcementMode = strings.ToLower(strings.TrimSpace(p.EnforcementMode))
	}
	for id, en := range toggles {
		if f, ok := c.families[id]; ok {
			f.Enabled = en
		}
	}
	return c.policy
}

// ActiveCount returns how many CRS 4.x rule families are active at the current paranoia level.
func (c *CRS4Catalog) ActiveCount() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	n := 0
	for _, f := range c.families {
		if f.Enabled && f.MinParanoia <= c.policy.ParanoiaLevel {
			n++
		}
	}
	return n
}

// JoinContinuations collapses SecLang backslash-continued lines (standard in OWASP CRS .conf files)
// while preserving starting line numbers for accurate diagnostics.
type LogicalLine struct {
	StartLine int
	Text      string
}

func JoinContinuations(raw string) []LogicalLine {
	rawLines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	var out []LogicalLine
	var buf strings.Builder
	start := 0
	for i, line := range rawLines {
		ln := i + 1
		trimmed := strings.TrimSpace(line)
		if buf.Len() == 0 {
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			start = ln
		}
		if strings.HasSuffix(trimmed, `\`) {
			buf.WriteString(strings.TrimSuffix(trimmed, `\`))
			buf.WriteByte(' ')
			continue
		}
		buf.WriteString(trimmed)
		out = append(out, LogicalLine{StartLine: start, Text: strings.TrimSpace(buf.String())})
		buf.Reset()
	}
	if buf.Len() > 0 {
		out = append(out, LogicalLine{StartLine: start, Text: strings.TrimSpace(buf.String())})
	}
	return out
}

var (
	rePCRELookaround = regexp.MustCompile(`\(\?[=!<]`)
	rePCREBackref    = regexp.MustCompile(`\\[1-9]`)
)

// DetectPCREOnlyConstructs flags PCRE2-only regex features (lookahead/lookbehind/backref)
// that require compatibility mapping or linear-time rewriting under Go RE2.
func DetectPCREOnlyConstructs(ruleLine string) []string {
	var hits []string
	if rePCRELookaround.MatchString(ruleLine) {
		hits = append(hits, "PCRE lookahead/lookbehind (?=/(?!/ (?<= /(?<!)")
	}
	if rePCREBackref.MatchString(ruleLine) {
		hits = append(hits, "PCRE backreference (\\1..\\9)")
	}
	return hits
}

func builtinCRS4Families() []CRSFamily {
	return []CRSFamily{
		{ID: "911", File: "REQUEST-911-METHOD-ENFORCEMENT.conf", Name: "HTTP 方法合规 (911)", Phase: "inbound", MinParanoia: 1, DefaultWeight: 5, CompatLevel: "L1_NATIVE", Description: "限制非法或未授权 HTTP 方法", Enabled: true},
		{ID: "913", File: "REQUEST-913-SCANNER-DETECTION.conf", Name: "扫描器与自动化工具 (913)", Phase: "inbound", MinParanoia: 1, DefaultWeight: 5, CompatLevel: "L1_NATIVE", Description: "识别安全扫描器 UA、特征头与脚本探针", Enabled: true},
		{ID: "920", File: "REQUEST-920-PROTOCOL-ENFORCEMENT.conf", Name: "HTTP 协议合规校验 (920)", Phase: "inbound", MinParanoia: 1, DefaultWeight: 4, CompatLevel: "L1_NATIVE", Description: "校验请求行、Host、Content-Length、编码范围与字节规范", Enabled: true},
		{ID: "921", File: "REQUEST-921-PROTOCOL-ATTACK.conf", Name: "协议攻击与请求走私 (921)", Phase: "inbound", MinParanoia: 1, DefaultWeight: 5, CompatLevel: "L1_NATIVE", Description: "拦截 HTTP 走私、响应拆分、头注入与参数污染", Enabled: true},
		{ID: "922", File: "REQUEST-922-MULTIPART-ATTACK.conf", Name: "Multipart 解析与上传协议 (922)", Phase: "inbound", MinParanoia: 1, DefaultWeight: 5, CompatLevel: "L1_NATIVE", Description: "防护畸形 Multipart 边界与编码绕过", Enabled: true},
		{ID: "930", File: "REQUEST-930-APPLICATION-ATTACK-LFI.conf", Name: "本地文件包含与路径穿越 (930)", Phase: "inbound", MinParanoia: 1, DefaultWeight: 5, CompatLevel: "L1_NATIVE", Description: "阻断目录穿越与敏感系统文件读取", Enabled: true},
		{ID: "931", File: "REQUEST-931-APPLICATION-ATTACK-RFI.conf", Name: "远程文件包含 (931)", Phase: "inbound", MinParanoia: 1, DefaultWeight: 5, CompatLevel: "L1_NATIVE", Description: "检测参数中嵌入的外部协议包含地址", Enabled: true},
		{ID: "932", File: "REQUEST-932-APPLICATION-ATTACK-RCE.conf", Name: "远程命令执行 RCE (932)", Phase: "inbound", MinParanoia: 1, DefaultWeight: 5, CompatLevel: "L2_SEMANTIC_MAPPED", Description: "Unix/Windows Shell 命令注入检测与语义融合", Enabled: true},
		{ID: "933", File: "REQUEST-933-APPLICATION-ATTACK-PHP.conf", Name: "PHP 代码注入与对象注入 (933)", Phase: "inbound", MinParanoia: 1, DefaultWeight: 5, CompatLevel: "L1_NATIVE", Description: "防护 PHP 标签、流包装器、反序列化与高危函数", Enabled: true},
		{ID: "934", File: "REQUEST-934-APPLICATION-ATTACK-GENERIC.conf", Name: "通用应用攻击 / Node / SSRF (934)", Phase: "inbound", MinParanoia: 1, DefaultWeight: 5, CompatLevel: "L2_SEMANTIC_MAPPED", Description: "覆盖 Node.js 注入、原型污染、SSRF 与表达式注入", Enabled: true},
		{ID: "941", File: "REQUEST-941-APPLICATION-ATTACK-XSS.conf", Name: "跨站脚本 XSS (941)", Phase: "inbound", MinParanoia: 1, DefaultWeight: 5, CompatLevel: "L2_SEMANTIC_MAPPED", Description: "融合 HTML5/DOM 词法 AST 引擎与 CRS XSS 规则", Enabled: true},
		{ID: "942", File: "REQUEST-942-APPLICATION-ATTACK-SQLI.conf", Name: "SQL 注入 SQLi (942)", Phase: "inbound", MinParanoia: 1, DefaultWeight: 5, CompatLevel: "L2_SEMANTIC_MAPPED", Description: "融合 SQL 词法 AST 引擎与 CRS SQLi 异常评分", Enabled: true},
		{ID: "943", File: "REQUEST-943-APPLICATION-ATTACK-SESSION-FIXATION.conf", Name: "会话固定攻击 (943)", Phase: "inbound", MinParanoia: 1, DefaultWeight: 5, CompatLevel: "L1_NATIVE", Description: "阻止通过 URL/Cookie 强制注入固定会话标识", Enabled: true},
		{ID: "944", File: "REQUEST-944-APPLICATION-ATTACK-JAVA.conf", Name: "Java 生态与反序列化攻击 (944)", Phase: "inbound", MinParanoia: 1, DefaultWeight: 5, CompatLevel: "L1_NATIVE", Description: "覆盖 JNDI、SpEL、OGNL 与 Java 序列化特征", Enabled: true},
		{ID: "949", File: "REQUEST-949-BLOCKING-EVALUATION.conf", Name: "入站异常评分终裁 (949)", Phase: "blocking", MinParanoia: 1, DefaultWeight: 5, CompatLevel: "L1_NATIVE", Description: "依据 InboundThreshold 与融合策略执行入站阻断", Enabled: true},
		{ID: "950", File: "RESPONSE-950-DATA-LEAKAGES.conf", Name: "响应侧通用数据泄露 (950)", Phase: "outbound", MinParanoia: 1, DefaultWeight: 4, CompatLevel: "L1_NATIVE", Description: "拦截目录列表、错误堆栈与凭据泄露", Enabled: true},
		{ID: "951", File: "RESPONSE-951-DATA-LEAKAGES-SQL.conf", Name: "数据库报错信息泄露 (951)", Phase: "outbound", MinParanoia: 1, DefaultWeight: 4, CompatLevel: "L1_NATIVE", Description: "拦截 MySQL/PostgreSQL/Oracle/MSSQL 报错回显", Enabled: true},
		{ID: "952", File: "RESPONSE-952-DATA-LEAKAGES-JAVA.conf", Name: "Java/PHP/IIS 源码与堆栈泄露 (952-954)", Phase: "outbound", MinParanoia: 1, DefaultWeight: 4, CompatLevel: "L1_NATIVE", Description: "拦截 JSP/PHP 源码与运行时调试页回显", Enabled: true},
		{ID: "955", File: "RESPONSE-955-WEB-SHELLS.conf", Name: "响应侧 WebShell 特征 (955/959)", Phase: "outbound", MinParanoia: 1, DefaultWeight: 5, CompatLevel: "L1_NATIVE", Description: "识别响应体中的后门终端回显并执行出站阻断", Enabled: true},
	}
}
