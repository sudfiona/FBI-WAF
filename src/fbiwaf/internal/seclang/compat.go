package seclang

import (
	"fmt"
	"strings"
)

// CompatLevel classifies a ModSecurity/Coraza directive or action.
type CompatLevel string

const (
	LevelL1 CompatLevel = "L1" // full semantic compatibility
	LevelL2 CompatLevel = "L2" // behaviorally compatible (mapped to native engine)
	LevelL3 CompatLevel = "L3" // explicitly rejected for safety with alternative guidance
)

// LineFinding reports the compatibility classification for one SecLang directive line.
type LineFinding struct {
	Line        int         `json:"line"`
	Directive   string      `json:"directive"`
	Level       CompatLevel `json:"level"`
	Message     string      `json:"message"`
	Alternative string      `json:"alternative,omitempty"`
}

// AnalysisReport summarizes a SecLang / ModSecurity / Coraza config analysis.
type AnalysisReport struct {
	TotalDirectives int           `json:"total_directives"`
	L1Count         int           `json:"l1_count"`
	L2Count         int           `json:"l2_count"`
	L3Count         int           `json:"l3_count"`
	CanImport       bool          `json:"can_import"`
	Findings        []LineFinding `json:"findings"`
}

var l3Directives = map[string]string{
	"secrulescript":        "请使用受控沙箱规则或自定义规则替代未受限的 SecRuleScript",
	"seccollectiontimeout": "请使用 expirevar 作为集合项唯一过期机制",
	"sechttpblkey":         "请使用内置权威开源威胁情报订阅中心替代外部 HttpBL 查询",
	"secgsblookupdb":       "请使用内置权威开源威胁情报订阅中心替代外部 GSB 库",
	"seccontentinjection":  "响应改写仅允许使用内置响应脱敏或安全响应头策略",
	"secremoterules":       "远程规则仅允许通过签名校验的开源规则订阅中心接入",
}

var l3Actions = map[string]string{
	"exec":   "禁止规则直接执行外部命令，请使用上传安全扫描链或受控沙箱",
	"pause":  "禁止规则阻塞 worker 进程，请使用频率限制与等候室排队削峰",
	"proxy":  "禁止规则运行期动态改写回源地址，请在站点上游策略中配置",
	"setuid": "禁止运行期切换进程属主，进程权限由部署层最小权限固定",
}

var l1Directives = map[string]bool{
	"secrule": true, "secaction": true, "secmarker": true, "secdefaultaction": true,
	"secruleengine": true, "secrequestbodyaccess": true, "secresponsebodyaccess": true,
	"secrequestbodylimit": true, "secrequestbodynofileslimit": true, "secrequestbodyinmemorylimit": true,
	"secargumentslimit": true, "secresponsebodylimit": true, "secresponsebodymimetype": true,
	"secruleremovebyid": true, "secruleremovebytag": true, "secruleremovebymsg": true,
	"secruleupdatetargetbyid": true, "secruleupdatetargetbytag": true, "secruleupdatetargetbymsg": true,
	"secruleupdateactionbyid": true, "secwebappid": true, "include": true, "includeoptional": true,
	"secpcrematchlimit": true, "secpcrematchlimitrecursion": true, "secauditengine": true,
	"secauditlogformat": true, "secauditlogrelevantstatus": true,
}

var l2Directives = map[string]bool{
	"secgeolookupdb": true, "secdebuglog": true, "secdebugloglevel": true,
	"secserversignature": true, "secunicodemapfile": true, "secunicodecodepage": true,
	"secconnengine": true, "secstreaminbodyinspection": true, "secstreamoutbodyinspection": true,
}

// AnalyzeSecLang inspects ModSecurity/Coraza configuration text and returns an L1/L2/L3 report.
func AnalyzeSecLang(raw string) AnalysisReport {
	rep := AnalysisReport{CanImport: true}
	for _, ll := range JoinContinuations(raw) {
		ln := ll.StartLine
		s := ll.Text
		fields := strings.Fields(s)
		if len(fields) == 0 {
			continue
		}
		dir := fields[0]
		low := strings.ToLower(dir)
		rep.TotalDirectives++

		if alt, bad := l3Directives[low]; bad {
			rep.L3Count++
			rep.CanImport = false
			rep.Findings = append(rep.Findings, LineFinding{
				Line: ln, Directive: dir, Level: LevelL3,
				Message: "显式拒绝高危或遗留指令", Alternative: alt,
			})
			continue
		}

		// Inspect actions inside SecRule / SecAction / SecDefaultAction for L3 actions or L2 operators.
		lowerLine := strings.ToLower(s)
		rejectedAction := false
		for act, alt := range l3Actions {
			if strings.Contains(lowerLine, ","+act+":") || strings.Contains(lowerLine, "\""+act+":") ||
				strings.Contains(lowerLine, ","+act+"\"") || strings.Contains(lowerLine, " "+act+":") {
				rep.L3Count++
				rep.CanImport = false
				rep.Findings = append(rep.Findings, LineFinding{
					Line: ln, Directive: dir + " (" + act + ")", Level: LevelL3,
					Message: fmt.Sprintf("显式拒绝危险动作 %s", act), Alternative: alt,
				})
				rejectedAction = true
				break
			}
		}
		if rejectedAction {
			continue
		}
		if strings.Contains(lowerLine, "ctl:ruleengine=off") || strings.Contains(lowerLine, "ctl:auditengine=off") {
			rep.L3Count++
			rep.CanImport = false
			rep.Findings = append(rep.Findings, LineFinding{
				Line: ln, Directive: dir + " (ctl)", Level: LevelL3,
				Message:     "禁止通过 ctl 动作关闭检测引擎或审计日志",
				Alternative: "请使用控制台带 TTL 的维护模式或护网只读模式",
			})
			continue
		}

		if strings.Contains(lowerLine, "@detectsqli") || strings.Contains(lowerLine, "@detectxss") || strings.Contains(lowerLine, "@rbl") {
			rep.L2Count++
			rep.Findings = append(rep.Findings, LineFinding{
				Line: ln, Directive: dir, Level: LevelL2,
				Message: "行为兼容：映射到内置词法 AST 语义引擎或异步情报查询",
			})
			continue
		}
		if pcreHits := DetectPCREOnlyConstructs(s); len(pcreHits) > 0 && l1Directives[low] {
			rep.L2Count++
			rep.Findings = append(rep.Findings, LineFinding{
				Line: ln, Directive: dir + " (@rx PCRE2)", Level: LevelL2,
				Message:     "检测到 PCRE2 扩展语法 (" + strings.Join(pcreHits, ", ") + ")，将映射至线性安全重写/语义引擎执行",
				Alternative: "建议优先采用 RE2 线性正则或拆分为 chain 规则以保持零 ReDoS 保证",
			})
			continue
		}
		if l1Directives[low] {
			rep.L1Count++
			rep.Findings = append(rep.Findings, LineFinding{
				Line: ln, Directive: dir, Level: LevelL1,
				Message: "语义完全兼容",
			})
			continue
		}
		if l2Directives[low] {
			rep.L2Count++
			rep.Findings = append(rep.Findings, LineFinding{
				Line: ln, Directive: dir, Level: LevelL2,
				Message: "行为兼容：映射到内置等价配置",
			})
			continue
		}
		rep.L3Count++
		rep.CanImport = false
		rep.Findings = append(rep.Findings, LineFinding{
			Line: ln, Directive: dir, Level: LevelL3,
			Message:     "未识别的指令，按安全原则显式拒绝（不静默忽略）",
			Alternative: "请核对指令拼写或改用自定义规则编排",
		})
	}
	return rep
}
