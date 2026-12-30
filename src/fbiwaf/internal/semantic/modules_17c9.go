package semantic

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// ModulePolicy controls one semantic module's enforcement mode and sensitivity level.
type ModulePolicy struct {
	Mode  string // block|observe|off
	Level string // low|medium|high
}

// PolicyFinding pairs a semantic Finding with its canonical module ID and effective action.
type PolicyFinding struct {
	Finding
	ModuleID string // one of the 15 canonical 17C.9.1 IDs
	Action   string // block|observe
}

var (
	crlfRe = regexp.MustCompile(`(?i)(%0d%0a|%0d|%0a|\r\n|\r|\n)\s*(set-cookie|location|content-length|content-type|transfer-encoding|http/1\.[01]|x-forwarded-for)\s*:`)
	ldapRe = regexp.MustCompile(`(?i)(\*\)\s*\(|\)\s*\(\s*[|&!]\s*\(|\(\s*objectclass\s*=\s*\*\s*\)|\)\s*\(\s*cn\s*=|\)\s*\(\s*uid\s*=)`)
	xpathRe = regexp.MustCompile(`(?i)('\s*or\s*'[^']*'\s*=\s*'[^']*'?|\|\s*//[a-z*]|count\s*\(\s*//|string-length\s*\(|substring\s*\(|ancestor::|following-sibling::)`)
	pathTravRe = regexp.MustCompile(`(?i)(\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|%2e%2e%5c|\.\.%2f|\.\.%5c|%252e%252e)`)
	exprInjRe = regexp.MustCompile(`(?i)(%\{#|t\s*\(\s*java\.lang\.(runtime|processbuilder)|@java\.lang\.runtime@|ognl\.ognlcontext|#context\s*\[|\$\{\s*t\s*\(|getruntime\s*\(\s*\)\s*\.exec)`)
	uploadExtRe = regexp.MustCompile(`(?i)\.(php[0-9]?|phtml|phar|jsp[x]?|asp[x]?|asa|cer|ashx|cfm|cgi)(\.|%00|;|$)`)
)

// CRLF detects CRLF / HTTP response splitting injection (17C.9.1).
func CRLF(v string) []Finding {
	if m := crlfRe.FindString(v); m != "" {
		return []Finding{{Type: "crlf", Severity: "HIGH", Score: 7, Msg: "检测到 CRLF 响应拆分注入特征", Evidence: trimEvidence(m)}}
	}
	return nil
}

// LDAP detects LDAP filter injection (17C.9.1).
func LDAP(v string) []Finding {
	if m := ldapRe.FindString(v); m != "" {
		return []Finding{{Type: "ldap", Severity: "HIGH", Score: 6, Msg: "检测到 LDAP 过滤器注入特征", Evidence: trimEvidence(m)}}
	}
	return nil
}

// XPath detects XPath injection (17C.9.1).
func XPath(v string) []Finding {
	if m := xpathRe.FindString(v); m != "" {
		return []Finding{{Type: "xpath", Severity: "HIGH", Score: 6, Msg: "检测到 XPath 查询注入特征", Evidence: trimEvidence(m)}}
	}
	return nil
}

// PathTraversal detects normalized directory traversal sequences (17C.9.1).
func PathTraversal(v string) []Finding {
	if m := pathTravRe.FindString(v); m != "" {
		score := 6
		if strings.Count(strings.ToLower(v), "..") >= 2 || strings.Contains(strings.ToLower(v), "etc/passwd") || strings.Contains(strings.ToLower(v), "win.ini") {
			score = 8
		}
		return []Finding{{Type: "path_traversal", Severity: "HIGH", Score: score, Msg: "检测到目录路径遍历特征", Evidence: trimEvidence(m)}}
	}
	return nil
}

// ExprInjection detects OGNL / SpEL / EL / SSTI expression injection (17C.9.1).
func ExprInjection(v string) []Finding {
	if m := exprInjRe.FindString(v); m != "" {
		return []Finding{{Type: "expr_injection", Severity: "CRITICAL", Score: 9, Msg: "检测到表达式注入 (OGNL/SpEL/EL) 特征", Evidence: trimEvidence(m)}}
	}
	return nil
}

// FileUpload detects malicious script upload filenames / double-extension bypasses (17C.9.1).
func FileUpload(filename, contentSnippet string) []Finding {
	if filename != "" && uploadExtRe.MatchString(filename) {
		return []Finding{{Type: "file_upload", Severity: "CRITICAL", Score: 9, Msg: "检测到高危脚本扩展名或双扩展名文件上传", Evidence: trimEvidence(filename)}}
	}
	if contentSnippet != "" && (strings.Contains(contentSnippet, "<?php") || strings.Contains(contentSnippet, "<%@ page")) {
		return []Finding{{Type: "file_upload", Severity: "HIGH", Score: 8, Msg: "检测到上传文件内容包含服务端脚本头", Evidence: trimEvidence(contentSnippet)}}
	}
	return nil
}

// CheckCSRF checks cross-origin state-changing requests for missing/mismatched Origin/Referer (17C.9.1).
func CheckCSRF(method, host string, hdr http.Header) []Finding {
	m := strings.ToUpper(method)
	if m != "POST" && m != "PUT" && m != "DELETE" && m != "PATCH" {
		return nil
	}
	reqHost := strings.ToLower(stripPort(host))
	if reqHost == "" {
		return nil
	}
	origin := strings.TrimSpace(hdr.Get("Origin"))
	if origin != "" && origin != "null" {
		if u, err := url.Parse(origin); err == nil && u.Hostname() != "" {
			if !strings.EqualFold(u.Hostname(), reqHost) {
				return []Finding{{Type: "csrf", Severity: "MEDIUM", Score: 5, Msg: "跨源写请求 Origin 与目标 Host 不一致", Field: "header:Origin", Evidence: origin}}
			}
		}
	}
	return nil
}

// CanonicalModuleID maps internal semantic Finding.Type to one of the 15 17C.9.1 module IDs.
func CanonicalModuleID(findingType string) string {
	switch strings.ToLower(strings.TrimSpace(findingType)) {
	case "sqli", "sql":
		return "sqli"
	case "xss":
		return "xss"
	case "rce", "cmdi", "cmd":
		return "rce"
	case "file_upload", "upload":
		return "file_upload"
	case "lfi", "rfi":
		return "lfi"
	case "ssrf":
		return "ssrf"
	case "deserialization", "deser":
		return "deserialization"
	case "xxe":
		return "xxe"
	case "csrf":
		return "csrf"
	case "crlf":
		return "crlf"
	case "ldap":
		return "ldap"
	case "xpath":
		return "xpath"
	case "path_traversal", "traversal":
		return "path_traversal"
	case "webshell":
		return "webshell"
	case "expr_injection", "ssti", "log4j", "ognl", "spel":
		return "expr_injection"
	default:
		return strings.ToLower(strings.TrimSpace(findingType))
	}
}

// MinScoreForLevel returns the minimum semantic score threshold for low/medium/high sensitivity.
func MinScoreForLevel(level string) int {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "low":
		return 7
	case "high":
		return 2
	default:
		return 4
	}
}

// EvaluateModules runs all 15 17C.9.1 semantic modules honoring per-module mode & level policies.
func EvaluateModules(args []Arg, method, host string, hdr http.Header, policies map[string]ModulePolicy) []PolicyFinding {
	policyOf := func(id string) ModulePolicy {
		if p, ok := policies[id]; ok {
			return p
		}
		if id == "csrf" {
			return ModulePolicy{Mode: "observe", Level: "medium"}
		}
		return ModulePolicy{Mode: "block", Level: "medium"}
	}

	var out []PolicyFinding
	appendIfAllowed := func(hits []Finding, field string) {
		for _, h := range hits {
			mid := CanonicalModuleID(h.Type)
			pol := policyOf(mid)
			if pol.Mode == "off" {
				continue
			}
			if h.Score < MinScoreForLevel(pol.Level) {
				continue
			}
			if h.Field == "" && field != "" {
				h.Field = field
			}
			act := "block"
			if pol.Mode == "observe" {
				act = "observe"
			}
			out = append(out, PolicyFinding{Finding: h, ModuleID: mid, Action: act})
		}
	}

	// CSRF check on state-changing requests
	if policyOf("csrf").Mode != "off" {
		appendIfAllowed(CheckCSRF(method, host, hdr), "header:Origin")
	}

	for _, a := range args {
		v := a.Value
		if v == "" {
			continue
		}
		if len(v) > 65536 {
			v = v[:65536]
		}
		fld := a.Where + ":" + a.Name
		low := lowerASCII(v)

		if policyOf("sqli").Mode != "off" && hasAny(low, sqlMarkers...) {
			appendIfAllowed(SQLi(v), fld)
		}
		if policyOf("xss").Mode != "off" && hasAny(low, xssMarkers...) {
			appendIfAllowed(XSS(v), fld)
		}
		if policyOf("rce").Mode != "off" && hasAny(low, rceMarkers...) {
			appendIfAllowed(RCE(v), fld)
		}
		if policyOf("lfi").Mode != "off" && hasAny(low, lfiMarkers...) {
			appendIfAllowed(LFI(v), fld)
		}
		if policyOf("ssrf").Mode != "off" && hasAny(low, ssrfMarkers...) {
			appendIfAllowed(SSRF(v), fld)
		}
		if policyOf("expr_injection").Mode != "off" {
			if hasAny(low, sstiMarkers...) {
				appendIfAllowed(SSTI(v), fld)
			}
			if hasAny(low, log4jMarkers...) {
				appendIfAllowed(Log4j(v), fld)
			}
			appendIfAllowed(ExprInjection(v), fld)
		}
		if policyOf("xxe").Mode != "off" && hasAny(low, xxeMarkers...) {
			appendIfAllowed(XXE(v), fld)
		}
		if policyOf("deserialization").Mode != "off" && hasAny(low, deserMarkers...) {
			appendIfAllowed(Deserialization(v, hdr), fld)
		}
		if policyOf("webshell").Mode != "off" && hasAny(low, webshellMarkers...) {
			appendIfAllowed(WebShell(v), fld)
		}
		if policyOf("crlf").Mode != "off" {
			appendIfAllowed(CRLF(v), fld)
		}
		if policyOf("ldap").Mode != "off" {
			appendIfAllowed(LDAP(v), fld)
		}
		if policyOf("xpath").Mode != "off" {
			appendIfAllowed(XPath(v), fld)
		}
		if policyOf("path_traversal").Mode != "off" {
			appendIfAllowed(PathTraversal(v), fld)
		}
		wLow := strings.ToLower(a.Where)
		nLow := strings.ToLower(a.Name)
		if policyOf("file_upload").Mode != "off" && (strings.Contains(wLow, "file") || strings.Contains(wLow, "multipart") || strings.Contains(nLow, "file") || strings.Contains(nLow, "upload")) {
			appendIfAllowed(FileUpload(v, v), fld)
		}
	}
	return out
}

func trimEvidence(s string) string {
	if len(s) > 120 {
		return s[:120]
	}
	return s
}

func stripPort(host string) string {
	if i := strings.LastIndexByte(host, ':'); i > 0 && !strings.Contains(host[i:], "]") {
		return host[:i]
	}
	return host
}
