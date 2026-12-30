package semantic

import (
	"regexp"
	"strings"
)

var (
	reXSSScript = regexp.MustCompile(`<\s*script[\s>/]`)
	// 结构标签是任何正常网页都会有的，单独出现不能当 XSS，权重必须低：
	// 之前把它们和 svg/iframe 混在 7 分档，导致响应体 "<html><body>hello"
	// 被判 7 分并拦掉正常页面。
	reXSSTag    = regexp.MustCompile(`<\s*(svg|iframe|object|embed|math|marquee|animate|set)\b`)
	reXSSStruct = regexp.MustCompile(`<\s*(html|body|form|input|button|base|meta|link|style|video|audio|details|textarea|select|template)\b`)
	reXSSImage  = regexp.MustCompile(`<\s*img\b`)
	reXSSAttr   = regexp.MustCompile(`(?s)<[^>]*\bon(load|error|click|mouseover|mouseenter|focus|blur|submit|change|animationstart|toggle|pointerover|begin|end|scroll|wheel|drag|drop|paste|copy|cut|input|keydown|keyup|keypress)\s*=`)
	reJSURI     = regexp.MustCompile(`(javascript|vbscript)\s*:`)
	reDataHTML  = regexp.MustCompile(`data\s*:\s*text/html`)
	reJSSink    = regexp.MustCompile(`(eval|alert|prompt|confirm|unescape|decodeURIComponent|fromCharCode|atob|Function)\s*\(`)
	reJSEncode  = regexp.MustCompile(`\\x[0-9a-f]{2}|\\u[0-9a-f]{4}|String\.fromCharCode`)
	reDOMSink   = regexp.MustCompile(`(document\.(cookie|domain|write|writeln)|window\.(location|name)|innerHTML|outerHTML|insertAdjacentHTML|setTimeout|setInterval|srcdoc)`)
	reHTMLTag   = regexp.MustCompile(`<\s*[a-z][a-z0-9]*(\s+[^>]*)?/?>`)
)

// XSS scores markup and script sinks in a candidate value.
func XSS(raw string) []Finding {
	if len(raw) < 4 || (!strings.Contains(raw, "<") && !strings.Contains(strings.ToLower(raw), "javascript")) {
		// still check pure script sinks such as javascript: inside href
		if !reJSURI.MatchString(strings.ToLower(raw)) {
			return nil
		}
	}
	s := normalize(raw)
	score := 0
	var why []string
	add := func(n int, r string) { score += n; why = append(why, r) }

	if reXSSScript.MatchString(s) {
		add(9, "script element")
	}
	if reXSSTag.MatchString(s) {
		add(7, "active HTML element")
	}
	if reXSSStruct.MatchString(s) {
		add(2, "page structure tag")
	}
	if reXSSImage.MatchString(s) {
		add(3, "img element")
	}
	if reXSSAttr.MatchString(s) {
		add(8, "inline event handler")
	}
	if reJSURI.MatchString(s) {
		add(7, "javascript: URI")
	}
	if reDataHTML.MatchString(s) {
		add(6, "data:text/html URI")
	}
	if reJSSink.MatchString(s) {
		add(3, "script API call")
	}
	if reJSEncode.MatchString(s) {
		add(2, "script string obfuscation")
	}
	if reDOMSink.MatchString(s) {
		add(2, "DOM sink reference")
	}
	if reHTMLTag.MatchString(s) && score == 0 {
		add(2, "HTML tag")
	}
	if strings.Contains(s, "{{") && strings.Contains(s, "}}") {
		add(2, "template braces")
	}
	// Merge HTML5/DOM state-machine Lexical AST analysis (handles slash-separated
	// attributes like <svg/onload=...> and entity-encoded executable URI schemes).
	astRep := AnalyzeXSSAST(raw)
	if astRep.Score > score {
		score = astRep.Score
		why = append(why, astRep.Reasons...)
	} else if len(astRep.Reasons) > 0 && astRep.Score >= 6 {
		why = append(why, astRep.Reasons...)
	}
	if score < 3 {
		return nil
	}
	if score > 10 {
		score = 10
	}
	return []Finding{{
		Type:     "xss",
		Severity: severityOf(score),
		Score:    score,
		Msg:      "cross-site scripting: " + strings.Join(dedup(why), ", "),
		Evidence: clip(raw, 256),
	}}
}
