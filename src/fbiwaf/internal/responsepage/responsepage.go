// Package responsepage renders public WAF responses without exposing request or
// rule details. It is independent of the application's configuration package.
package responsepage

import (
	"bytes"
	_ "embed"
	"fmt"
	"html/template"
	"io"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	xhtml "golang.org/x/net/html"
)

// Config is a complete response-page theme. Empty values use built-in defaults.
// HTML is trusted administrator markup, with a deliberately small placeholder
// language (no template expressions, functions, or access to request objects).
type Config struct {
	BrandName        string `json:"brand_name,omitempty"`
	AccentColor      string `json:"accent_color,omitempty"`
	SupportURL       string `json:"support_url,omitempty"`
	SupportText      string `json:"support_text,omitempty"`
	FooterText       string `json:"footer_text,omitempty"`
	BlockTitle       string `json:"block_title,omitempty"`
	BlockMessage     string `json:"block_message,omitempty"`
	ErrorTitle       string `json:"error_title,omitempty"`
	ErrorMessage     string `json:"error_message,omitempty"`
	ChallengeTitle   string `json:"challenge_title,omitempty"`
	ChallengeMessage string `json:"challenge_message,omitempty"`
	BlockHTML        string `json:"block_html,omitempty"`
	ErrorHTML        string `json:"error_html,omitempty"`
	ChallengeHTML    string `json:"challenge_html,omitempty"`
}

const maxHTMLBytes = 64 * 1024

var accentPattern = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

//go:embed default.html
var defaultHTML string

var placeholderFields = map[string]string{
	"brand_name": "BrandName", "title": "Title", "message": "Message",
	"status": "Status", "trace_id": "TraceID", "support_url": "SupportURL",
	"support_text": "SupportText", "footer_text": "FooterText",
	"accent_color": "AccentColor", "challenge": "Challenge",
}

type pageData struct {
	BrandName, AccentColor, SupportURL, SupportText, FooterText string
	Title, Message, Status, TraceID, Eyebrow, Advice, Kind      string
	Challenge                                                   template.HTML
	IsChallenge                                                 bool
}

// Validate checks limits, safe theme values, and every custom template. Limits
// are Unicode character counts for copy and byte counts for URLs and HTML.
// ChallengeHTML must contain exactly one literal {{challenge}} in HTML body
// context so that the runtime's trusted widget is neither escaped nor dropped.
func Validate(c Config) error {
	_, err := prepareConfig(c)
	return err
}

func prepareConfig(c Config) (*preparedConfig, error) {
	for _, field := range []struct {
		name, value string
		limit       int
	}{
		{"brand_name", c.BrandName, 80}, {"support_text", c.SupportText, 120},
		{"footer_text", c.FooterText, 240}, {"block_title", c.BlockTitle, 120},
		{"error_title", c.ErrorTitle, 120}, {"challenge_title", c.ChallengeTitle, 120},
		{"block_message", c.BlockMessage, 1000}, {"error_message", c.ErrorMessage, 1000},
		{"challenge_message", c.ChallengeMessage, 1000},
	} {
		if !utf8.ValidString(field.value) || utf8.RuneCountInString(field.value) > field.limit {
			return nil, fmt.Errorf("responsepage: %s must be valid UTF-8 and at most %d characters", field.name, field.limit)
		}
	}
	if c.AccentColor != "" && !accentPattern.MatchString(c.AccentColor) {
		return nil, fmt.Errorf("responsepage: accent_color must be #RRGGBB")
	}
	if err := validateSupportURL(c.SupportURL); err != nil {
		return nil, err
	}
	prepared := &preparedConfig{}
	total := 0
	for index, field := range []struct{ name, source string }{
		{"block_html", c.BlockHTML}, {"error_html", c.ErrorHTML}, {"challenge_html", c.ChallengeHTML},
	} {
		total += len(field.source)
		if len(field.source) > maxHTMLBytes || !utf8.ValidString(field.source) {
			return nil, fmt.Errorf("responsepage: %s must be valid UTF-8 and at most 64 KiB", field.name)
		}
		if field.source != "" {
			compiled, err := compileCustom(field.name, field.source, field.name == "challenge_html")
			if err != nil {
				return nil, err
			}
			prepared.templates[index] = compiled
		}
	}
	if total > 3*maxHTMLBytes {
		return nil, fmt.Errorf("responsepage: combined HTML exceeds 192 KiB")
	}
	return prepared, nil
}

func validateSupportURL(value string) error {
	if value == "" {
		return nil
	}
	bad := func() error {
		return fmt.Errorf("responsepage: support_url must be an absolute http(s) URL without credentials or control characters")
	}
	if len(value) > 2048 || !utf8.ValidString(value) || strings.ContainsAny(value, `\`) || strings.IndexFunc(value, unicode.IsSpace) >= 0 || strings.IndexFunc(value, unicode.IsControl) >= 0 {
		return bad()
	}
	u, err := url.Parse(value)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.Hostname() == "" || u.User != nil || u.Opaque != "" {
		return bad()
	}
	// Reject encoded controls too, including double-encoded forms. No request
	// is made to this URL; private hosts are valid administrator contact links.
	decoded := value
	for i := 0; i < len(value); i++ {
		next, err := url.PathUnescape(decoded)
		if err != nil {
			// A decoded literal '%' is harmless; the original URL parsed above.
			break
		}
		if strings.IndexFunc(next, unicode.IsControl) >= 0 {
			return bad()
		}
		if next == decoded {
			break
		}
		decoded = next
	}
	return nil
}

func compileCustom(name, source string, requireChallenge bool) (*template.Template, error) {
	var translated strings.Builder
	challengeCount := 0
	for rest := source; rest != ""; {
		start := strings.Index(rest, "{{")
		if start < 0 {
			if strings.Contains(rest, "}}") {
				return nil, fmt.Errorf("responsepage: %s has unmatched template delimiters", name)
			}
			translated.WriteString(rest)
			break
		}
		if strings.Contains(rest[:start], "}}") {
			return nil, fmt.Errorf("responsepage: %s has unmatched template delimiters", name)
		}
		translated.WriteString(rest[:start])
		rest = rest[start+2:]
		end := strings.Index(rest, "}}")
		if end < 0 {
			return nil, fmt.Errorf("responsepage: %s has an unclosed placeholder", name)
		}
		field, ok := placeholderFields[rest[:end]]
		if !ok {
			return nil, fmt.Errorf("responsepage: %s contains an unknown placeholder", name)
		}
		if field == "Challenge" {
			challengeCount++
		}
		translated.WriteString("{{." + field + "}}")
		rest = rest[end+2:]
	}
	if requireChallenge && challengeCount != 1 {
		return nil, fmt.Errorf("responsepage: %s requires exactly one {{challenge}} placeholder", name)
	}
	if requireChallenge && !challengeInBody(source) {
		return nil, fmt.Errorf("responsepage: %s challenge placeholder must be in HTML body context", name)
	}
	t, err := template.New(name).Parse(translated.String())
	if err != nil {
		return nil, fmt.Errorf("responsepage: invalid %s template: %w", name, err)
	}
	// Execute as well as parse: html/template only resolves unsafe/ambiguous
	// contexts on execution. A raw HTML marker proves the widget survives in
	// HTML body context (not an attribute, comment, script, style or textarea).
	const marker = `<fbiwaf-widget-probe data-probe="ok"></fbiwaf-widget-probe>`
	var probe bytes.Buffer
	if err := t.Execute(&probe, pageData{Challenge: template.HTML(marker)}); err != nil {
		return nil, fmt.Errorf("responsepage: unsafe %s template context: %w", name, err)
	}
	if requireChallenge && strings.Count(probe.String(), marker) != 1 {
		return nil, fmt.Errorf("responsepage: %s challenge placeholder must be in HTML body context", name)
	}
	return t, nil
}

// challengeInBody checks source tokens as well as html/template's output probe.
// html/template treats inert <template> contents as ordinary HTML, while HTML
// parsers can move invalid head text into the body; neither alone proves the
// administrator placed a usable widget in normal body data.
func challengeInBody(source string) bool {
	z := xhtml.NewTokenizer(strings.NewReader(source))
	forbidden := map[string]bool{
		"head": true, "title": true, "script": true, "style": true,
		"textarea": true, "template": true, "noscript": true, "xmp": true,
		"iframe": true, "noembed": true, "noframes": true, "plaintext": true,
		"svg": true, "math": true, "select": true, "option": true,
	}
	var stack []string
	found := false
	for {
		kind := z.Next()
		if kind == xhtml.ErrorToken {
			return z.Err() == io.EOF && found
		}
		if strings.Contains(string(z.Raw()), "{{challenge}}") {
			if kind != xhtml.TextToken || len(stack) != 0 {
				return false
			}
			found = true
		}
		switch kind {
		case xhtml.StartTagToken, xhtml.SelfClosingTagToken:
			tag, _ := z.TagName()
			if forbidden[string(tag)] {
				// In HTML, a slash does not close non-void elements such as
				// <template/>. Conservatively keep these contexts open too.
				stack = append(stack, string(tag))
			}
		case xhtml.EndTagToken:
			tag, _ := z.TagName()
			if len(stack) > 0 && stack[len(stack)-1] == string(tag) {
				stack = stack[:len(stack)-1]
			}
		}
	}
}

// Render selects a complete theme: nil override inherits global; a non-nil
// override replaces global entirely, including empty fields. It returns no
// partial output on error; callers can retry with Config{} as a safe fallback.
// Only challengeHTML is trusted runtime HTML. The caller owns its nonce/CSP,
// HTTP headers, and HEAD handling. Never pass request-controlled HTML here.
func Render(global Config, override *Config, kind string, status int, traceID string, challengeHTML string) ([]byte, error) {
	if kind != "block" && kind != "error" && kind != "challenge" {
		return nil, fmt.Errorf("responsepage: unsupported page kind")
	}
	if status < 100 || status > 599 {
		return nil, fmt.Errorf("responsepage: invalid HTTP status")
	}
	c := global
	if override != nil {
		c = *override
	}
	prepared, err := renderCache.get(c)
	if err != nil {
		return nil, err
	}
	d := pageData{
		BrandName: orDefault(c.BrandName, "FBI-WAF"), AccentColor: orDefault(c.AccentColor, "#087F68"),
		SupportURL: c.SupportURL, SupportText: orDefault(c.SupportText, "联系网站管理员"),
		FooterText: orDefault(c.FooterText, "由 FBI-WAF 守护每一次连接"),
		Status:     strconv.Itoa(status), TraceID: orDefault(traceID, "未提供"), Kind: kind,
	}
	title, message, eyebrow, advice := defaultCopy(kind, status)
	d.Title, d.Message, d.Eyebrow, d.Advice = title, message, eyebrow, advice
	index := 0
	switch kind {
	case "block":
		d.Title, d.Message = orDefault(c.BlockTitle, title), orDefault(c.BlockMessage, message)
	case "error":
		d.Title, d.Message = orDefault(c.ErrorTitle, title), orDefault(c.ErrorMessage, message)
		index = 1
	case "challenge":
		d.Title, d.Message = orDefault(c.ChallengeTitle, title), orDefault(c.ChallengeMessage, message)
		d.Challenge, d.IsChallenge = template.HTML(challengeHTML), true
		index = 2
	}
	t := prepared.templates[index]
	if t == nil {
		t, err = builtInTemplate()
		if err != nil {
			return nil, err
		}
	}
	var output bytes.Buffer
	if err := t.Execute(&output, d); err != nil {
		return nil, fmt.Errorf("responsepage: render failed: %w", err)
	}
	return output.Bytes(), nil
}

func orDefault(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

func defaultCopy(kind string, status int) (title, message, eyebrow, advice string) {
	if kind == "challenge" {
		return "确认一下，即可继续", "为保障网站与访客的安全，请完成下方验证。验证通过后即可继续访问。", "SECURITY CHECK · 安全验证", "请保持此页面打开，按提示完成验证。"
	}
	if kind == "block" {
		if status == 429 {
			return "访问有些频繁，请稍候", "当前请求较多，网站暂时限制了访问频率。请稍等片刻后重试。", "RATE LIMITED · 访问限流", "暂停片刻再试，通常就能恢复访问。"
		}
		return "这次访问已被安全保护拦截", "网站的安全策略暂时阻止了此请求。如果您认为这是一次误拦截，请联系网站管理员。", "ACCESS PROTECTED · 访问保护", "您可以返回首页，或提供请求号以便管理员核查。"
	}
	switch status {
	case 400:
		title, message = "请求暂时无法处理", "本次请求的格式无法被网站接受。请检查输入，或返回首页重新访问。"
	case 421:
		title, message = "暂时无法连接此站点", "当前连接无法完成此站点的访问。请确认网址后重新打开页面。"
	case 429:
		title, message = "访问有些频繁，请稍候", "当前请求较多，请稍等片刻后重试。"
	case 500:
		title, message = "网站暂时遇到问题", "本次请求暂时未能完成。请稍后重试，或联系网站管理员。"
	case 502:
		title, message = "网站暂时无法响应", "我们暂时未能获取网站的有效响应。请稍后重新访问。"
	case 503:
		title, message = "网站正在稍作休息", "网站暂时不可用，可能正在维护或处理较多请求。请稍后重试。"
	case 504:
		title, message = "这次响应比预期更久", "等待网站响应的时间较长，本次连接已结束。请稍后重新访问。"
	default:
		title, message = "暂时无法完成访问", "本次请求暂时未能完成。请稍后重试，若问题持续，请联系网站管理员。"
	}
	return title, message, "CONNECTION PAUSED · 连接暂缓", "稍后重新访问；若仍有问题，请提供下方请求号。"
}


// StarterHTML returns a clean, editable SafeLine-style custom HTML template
// with pure-CSS motion, pre-wired with supported {{...}} placeholders for the given kind.
func StarterHTML(kind string) string {
	barGrad := "linear-gradient(90deg,#f53f3f,#ff7a7a,#f53f3f)"
	glow := "#f53f3f"
	badgeText := "HTTP {{status}} · ACCESS BLOCKED"
	emblemSVG := `<svg viewBox="0 0 48 48" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"><path d="M24 5 40 11v12c0 10.4-6.8 18.2-16 22C14.8 41.2 8 33.4 8 23V11Z"/><path d="m18.5 18.5 11 11M29.5 18.5l-11 11"/></svg>`
	widgetBlock := ""
	if kind == "error" {
		barGrad = "linear-gradient(90deg,#ff7d00,#fbbf24,#ff7d00)"
		glow = "#ff7d00"
		badgeText = "HTTP {{status}} · SERVICE NOTICE"
		emblemSVG = `<svg viewBox="0 0 48 48" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"><path d="M24 5 40 11v12c0 10.4-6.8 18.2-16 22C14.8 41.2 8 33.4 8 23V11Z"/><path d="M24 16v10M24 31.5v.5"/></svg>`
	} else if kind == "challenge" {
		barGrad = "linear-gradient(90deg,{{accent_color}},#2de2a6,{{accent_color}})"
		glow = "{{accent_color}}"
		badgeText = "HTTP {{status}} · SECURITY CHECK"
		emblemSVG = `<svg viewBox="0 0 48 48" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"><path d="M24 5 40 11v12c0 10.4-6.8 18.2-16 22C14.8 41.2 8 33.4 8 23V11Z"/><path d="m17 24.5 4.8 4.8L31.5 19.5"/></svg>`
		widgetBlock = "\n      <div class=\"widget\">{{challenge}}</div>"
	}
	return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{title}} · {{brand_name}}</title>
<style>
*{box-sizing:border-box}
@keyframes cardRise{from{opacity:0;transform:translateY(16px) scale(.985)}to{opacity:1;transform:none} }
@keyframes barFlow{0%{background-position:0% 50%}50%{background-position:100% 50%}100%{background-position:0% 50%} }
@keyframes radarPulse{0%{transform:scale(.82);opacity:.65}75%,100%{transform:scale(1.52);opacity:0} }
@keyframes orbitSpin{to{transform:rotate(360deg)} }
@keyframes shieldFloat{0%,100%{transform:translateY(0)}50%{transform:translateY(-4px)} }
@keyframes dotBeat{0%,100%{transform:scale(1);opacity:1}50%{transform:scale(1.45);opacity:.45} }
body{margin:0;min-height:100vh;background:radial-gradient(circle,rgba(15,23,42,.045) 1px,transparent 1px) 0 0/22px 22px,#f2f5f9;color:#1d2129;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;display:flex;align-items:center;justify-content:center;padding:24px 16px}
.wrap{width:min(100%,580px);animation:cardRise .55s cubic-bezier(.16,1,.3,1) both}
.card{background:rgba(255,255,255,.96);border:1px solid #e5e8ef;border-radius:18px;box-shadow:0 18px 50px rgba(15,23,42,.08);overflow:hidden;text-align:center}
.bar{height:4px;background:` + barGrad + `;background-size:200% 100%;animation:barFlow 4s ease-in-out infinite}
.head{display:flex;align-items:center;justify-content:space-between;padding:15px 24px;border-bottom:1px solid #e5e8ef;font-size:15px;font-weight:700}
.pill{display:inline-flex;align-items:center;gap:6px;padding:4px 11px;border-radius:999px;background:rgba(0,181,120,.12);color:#00b578;font-size:11.5px;font-weight:600}
.pill i{width:6px;height:6px;border-radius:50%;background:currentColor;display:inline-block;animation:dotBeat 1.8s ease-in-out infinite}
.body{padding:34px 30px 28px}
.stage{position:relative;width:100px;height:100px;margin:0 auto 18px;display:grid;place-items:center}
.ring{position:absolute;inset:8px;border-radius:50%;border:2px solid ` + glow + `;opacity:0;animation:radarPulse 2.6s cubic-bezier(0,.6,.4,1) infinite}
.ring.r2{animation-delay:1.3s}
.orbit{position:absolute;inset:0;border-radius:50%;border:1.5px dashed ` + glow + `;opacity:.35;animation:orbitSpin 18s linear infinite}
.emblem{position:relative;z-index:1;width:74px;height:74px;border-radius:50%;display:grid;place-items:center;background:rgba(245,63,63,.12);color:` + glow + `;animation:shieldFloat 3.6s ease-in-out infinite}
.emblem svg{width:36px;height:36px}
.status{display:inline-block;padding:4px 12px;border-radius:999px;background:#f6f8fb;border:1px solid #e5e8ef;font:600 12px ui-monospace,monospace;color:#4e5969}
h1{font-size:24px;margin:14px 0 10px;letter-spacing:-.02em}
.msg{font-size:14px;color:#4e5969;margin:0 auto;max-width:44ch;line-height:1.65}
.widget{margin:20px 0}
.ev{margin-top:22px;padding:13px 16px;border-radius:12px;background:#f6f8fb;border:1px solid #e5e8ef;font-size:12.5px;color:#4e5969;display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}
.ev code{font:600 12px ui-monospace,monospace;color:#1d2129;background:#fff;border:1px solid #e5e8ef;padding:3px 10px;border-radius:6px}
.actions{margin-top:22px;display:flex;justify-content:center;gap:10px;flex-wrap:wrap}
.btn{display:inline-flex;align-items:center;justify-content:center;min-height:40px;padding:0 20px;border-radius:9px;text-decoration:none;font-size:13.5px;font-weight:600;border:1px solid #e5e8ef;color:#1d2129;transition:transform .16s ease}
.btn.primary{background:{{accent_color}};border-color:{{accent_color}};color:#fff;box-shadow:0 6px 18px rgba(0,181,120,.28)}
.btn:hover{transform:translateY(-1px)}
.foot{margin-top:14px;text-align:center;font-size:12px;color:#86909c}
</style>
</head>
<body>
<div class="wrap">
  <main class="card">
    <div class="bar"></div>
    <header class="head"><span>{{brand_name}}</span><span class="pill"><i></i>Web 安全防护运行中</span></header>
    <div class="body">
      <div class="stage"><span class="ring"></span><span class="ring r2"></span><span class="orbit"></span><div class="emblem">` + emblemSVG + `</div></div>
      <div class="status">` + badgeText + `</div>
      <h1>{{title}}</h1>
      <p class="msg">{{message}}</p>` + widgetBlock + `
      <div class="ev"><span>事件 ID (Event ID)</span><code>{{trace_id}}</code></div>
      <div class="actions">
        <a class="btn primary" href="/">返回首页</a>
        <a class="btn" href="{{support_url}}" rel="noopener noreferrer">{{support_text}}</a>
      </div>
    </div>
  </main>
  <p class="foot">{{footer_text}}</p>
</div>
</body>
</html>`
}
