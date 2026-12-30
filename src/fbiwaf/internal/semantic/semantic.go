package semantic

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

// Arg is one inspected argument.
type Arg struct {
	Name  string
	Value string
	Where string
}

// AnalyzeArgs runs every semantic detector over every argument value.
// Each detector is cheap (regex driven) and returns only scored hits.
func AnalyzeArgs(args []Arg) []Finding {
	var out []Finding
	for _, a := range args {
		v := a.Value
		if len(v) == 0 {
			continue
		}
		// Values that are far longer than any realistic parameter are cut;
		// a 2MB body scan is handled separately by Analyzer.ScanBody.
		if len(v) > 65536 {
			v = v[:65536]
		}
		hits := runAll(v, nil)
		for i := range hits {
			hits[i].Field = a.Where + ":" + a.Name
		}
		out = append(out, hits...)
	}
	return out
}

// AnalyzeText runs detectors over a body that has no key/value structure.
func AnalyzeText(text string, hdr http.Header) []Finding {
	if len(text) > 1<<20 {
		text = text[:1<<20]
	}
	return runAll(text, hdr)
}

func runAll(v string, hdr http.Header) []Finding {
	var out []Finding
	// Detector gates: a detector only runs when a cheap marker scan says its
	// payload family is even representable in this value. Real matches always
	// carry one of the marker tokens below, so an absent marker means the
	// detector's regexes cannot fire. This removes the quadratic MatchString
	// cost on ordinary JSON bodies, which was the dominant CPU consumer.
	low := lowerASCII(v)
	if hasAny(low, sqlMarkers...) {
		out = append(out, SQLi(v)...)
	}
	if hasAny(low, xssMarkers...) {
		out = append(out, XSS(v)...)
	}
	if hasAny(low, rceMarkers...) {
		out = append(out, RCE(v)...)
	}
	if hasAny(low, lfiMarkers...) {
		out = append(out, LFI(v)...)
	}
	if hasAny(low, ssrfMarkers...) {
		out = append(out, SSRF(v)...)
	}
	if hasAny(low, sstiMarkers...) {
		out = append(out, SSTI(v)...)
	}
	if hasAny(low, xxeMarkers...) {
		out = append(out, XXE(v)...)
	}
	if hasAny(low, log4jMarkers...) {
		out = append(out, Log4j(v)...)
	}
	if hasAny(low, deserMarkers...) {
		out = append(out, Deserialization(v, hdr)...)
	}
	if hasAny(low, webshellMarkers...) {
		out = append(out, WebShell(v)...)
	}
	if ext := runExternalPacks(v, low); len(ext) > 0 {
		out = append(out, ext...)
	}
	// Layer 3: SafeLine-grade Intelligent Semantic Engine (SQLChop/XSSChop + Global Corpus ML + Daily Self-Learned Deltas)
	if len(out) == 0 && len(v) >= 6 {
		sv := DefaultSmartEngine().Inspect(v)
		if sv.Malicious && sv.Action == "block" {
			ev := v
			if len(ev) > 96 {
				ev = ev[:96]
			}
			msg := "智能语义分析引擎判定高危载荷"
			if len(sv.MatchedReasons) > 0 {
				msg = sv.MatchedReasons[0]
			}
			out = append(out, Finding{
				Type:     sv.AttackType,
				Score:    sv.CombinedScore,
				Severity: "HIGH",
				Msg:      msg,
				Evidence: ev,
			})
		}
	}
	return out
}

var (
	sqlMarkers = []string{
		"'", "\"", "`", "select", "union", "insert", "update", "delete", "drop ",
		"sleep", "benchmark", "waitfor", "information_schema", "load_file",
		"outfile", "dumpfile", "xp_", "extractvalue", "updatexml", "having",
		"order by", "group by", "char(", "concat(", "0x", "sqlite_master",
		"pg_catalog", "sys.objects", "or 1", "and 1", "or '", "and '", "%bf%27",
		"%2527", "exec", "declare",
		// 注释 / 分隔符包裹的绕过形态（1/**/or/**/1=1、or(、1=1 等）
		"/*", "--", "1=1", "or(", "and(", "or/**/", "and/**/",
	}
	xssMarkers = []string{
		"<", "javascript", "vbscript", "onerror", "onload", "onclick",
		"onmouse", "onfocus", "onblur", "svg", "iframe", "object", "embed",
		"document.", "fromcharcode", "window.", "data:text/html", "eval(",
		"expression(", "-moz-binding", "srcdoc",
	}
	rceMarkers = []string{
		";", "|", "`", "$(", "${", "&&", "||", "cmd", "powershell", "bash",
		"/bin/", "system(", "exec(", "passthru", "shell_exec", "eval(",
		"/dev/tcp", "mkfifo", "downloadstring", "iex", "certutil", "wget",
		"curl", "nc ", "python", "perl", "runtime.getruntime", "processbuilder",
	}
	lfiMarkers = []string{
		"..", "://", "/etc/", "/proc/", "/root/", "web.config", "id_rsa",
		"bash_history", "win.ini", "boot.ini", "php://", "zip://", "phar://",
		"data://", "expect://", "gopher://",
	}
	ssrfMarkers = []string{
		"://", "127.", "localhost", "169.254", "10.", "192.168", "172.",
		"0.0.0.0", "::1", "metadata", "2130706433", "0x7f", "instance-data",
		"100.100.100.200",
	}
	sstiMarkers = []string{
		"{{", "${", "#{", "<%", "{*", "$[", "__class__", "__mro__",
		"__subclasses__", "__globals__", "__builtins__", "getclass",
		"processbuilder", "runtime", "_self.", "_context.", "freemarker",
	}
	xxeMarkers = []string{
		"<!entity", "<!doctype", "<!element", "<!attlist", "&",
	}
	log4jMarkers = []string{
		"${", "jndi", "lower:", "upper:", "env:", "sys:", "::-",
	}
	deserMarkers = []string{
		"ro0ab", "aced0005", "__reduce__", "!!python", "o:", "a:",
		"ysoserial", "objectinputstream",
	}
	webshellMarkers = []string{
		"<?php", "<%", "eval(", "assert(", "base64_decode", "gzinflate",
		"str_rot13", "system(", "passthru", "shell_exec", "preg_replace",
		"$_post", "$_request", "$_get",
	}
)

// lowerASCII folds ASCII uppercase to lowercase without touching other bytes.
func lowerASCII(s string) string {
	b := []byte(s)
	for i := 0; i < len(b); i++ {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 32
		}
	}
	return string(b)
}

func hasAny(low string, marks ...string) bool {
	for _, m := range marks {
		if strings.Contains(low, m) {
			return true
		}
	}
	return false
}

// CheckProtocol validates HTTP framing and header hygiene.
func CheckProtocol(hdr http.Header, method, uri, host string) []Finding {
	var out []Finding
	cl := hdr.Values("Content-Length")
	te := hdr.Values("Transfer-Encoding")
	if len(cl) > 1 {
		out = append(out, Finding{
			Type: "protocol", Severity: "HIGH", Score: 8,
			Msg: "duplicate Content-Length headers (request smuggling)", Field: "headers",
			Evidence: fmt.Sprint(cl),
		})
	}
	if len(cl) > 0 && len(te) > 0 {
		out = append(out, Finding{
			Type: "protocol", Severity: "CRITICAL", Score: 9,
			Msg: "Content-Length and Transfer-Encoding coexist (smuggling)", Field: "headers",
		})
	}
	for _, v := range te {
		if strings.Contains(strings.ToLower(v), "chunked") && len(te) > 1 {
			out = append(out, Finding{
				Type: "protocol", Severity: "CRITICAL", Score: 9,
				Msg: "multiple Transfer-Encoding headers", Field: "headers",
			})
			break
		}
	}
	if strings.ContainsAny(uri, "\r\n\x00") {
		out = append(out, Finding{
			Type: "protocol", Severity: "HIGH", Score: 8,
			Msg: "CR/LF or NUL in request target", Field: "request_uri",
		})
	}
	// 编码后的 CR/LF/NUL 同样具备响应拆分/头注入能力（%0d%0a、%00、%250d 等）
	if low := strings.ToLower(uri); strings.Contains(low, "%0d") || strings.Contains(low, "%0a") ||
		strings.Contains(low, "%00") || strings.Contains(low, "%250d") || strings.Contains(low, "%250a") {
		out = append(out, Finding{
			Type: "protocol", Severity: "HIGH", Score: 8,
			Msg: "encoded CR/LF or NUL in request target", Field: "request_uri",
			Evidence: clip(uri, 64),
		})
	}
	if strings.Contains(uri, "..") {
		out = append(out, Finding{
			Type: "protocol", Severity: "MEDIUM", Score: 5,
			Msg: "dot-dot sequence in request target", Field: "request_uri",
		})
	}
	if len(uri) > 8192 {
		out = append(out, Finding{
			Type: "protocol", Severity: "MEDIUM", Score: 5,
			Msg: fmt.Sprintf("oversized request target (%d bytes)", len(uri)), Field: "request_uri",
		})
	}
	if strings.Count(hdr.Get("X-Forwarded-For"), ",") > 4 {
		out = append(out, Finding{
			Type: "protocol", Severity: "LOW", Score: 3,
			Msg: "long X-Forwarded-For chain", Field: "headers",
		})
	}
	if host == "" {
		out = append(out, Finding{
			Type: "protocol", Severity: "MEDIUM", Score: 4,
			Msg: "missing Host header", Field: "headers",
		})
	}
	switch method {
	case "GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "PATCH", "PROPFIND", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK":
	default:
		out = append(out, Finding{
			Type: "protocol", Severity: "MEDIUM", Score: 5,
			Msg: "unusual HTTP method: " + method, Field: "request_method",
		})
	}
	return out
}

// Analyzer bundles thresholds so callers can tune sensitivity per site.
type Analyzer struct {
	MinScore int
}

// Analyze applies the analyzer's noise floor.
func (an Analyzer) Analyze(args []Arg) []Finding {
	all := AnalyzeArgs(args)
	if an.MinScore <= 0 {
		return all
	}
	out := all[:0]
	for _, f := range all {
		if f.Score >= an.MinScore {
			out = append(out, f)
		}
	}
	return out
}

var reRawReqLine = regexp.MustCompile(`(?i)(^|\r\n\r\n|\n\n)(GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH|CONNECT|TRACE) \S+ HTTP/1\.[01]`)

// SmugglingBody flags a body carrying a second HTTP request line behind a
// chunked terminator -- the classic TE.CL / CL.TE smuggle signature.
// chunked comes from http.Request.TransferEncoding: Go removes the
// Transfer-Encoding header itself once it has framed the request.
func SmugglingBody(chunked bool, body []byte) (string, bool) {
	if !chunked || len(body) == 0 {
		return "", false
	}
	if m := reRawReqLine.Find(body); m != nil {
		n := len(m)
		if n > 96 {
			n = 96
		}
		return string(m[:n]), true
	}
	return "", false
}
