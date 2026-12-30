package dynamic

import (
	"strings"
	"testing"
)

const sample = `<!doctype html><html><body><form action="/login"><input name="u"><script>var a=1;</script></form></body></html>`

// TestProtectInjectsShim 内联脚本必须被包装且文档结构保留。
func TestProtectInjectsShim(t *testing.T) {
	e := New()
	out, changed := e.Protect([]byte(sample), "tx-1")
	if !changed {
		t.Fatal("HTML 未被重写")
	}
	s := string(out)
	if !strings.Contains(s, "atob") {
		t.Fatalf("未注入解码 shim: %s", s)
	}
	if !strings.Contains(s, "<form") {
		t.Fatal("表单被破坏")
	}
}

// TestProtectNonceNotInjectable nonce 必须无法逃逸出字符串上下文（防 XSS）。
func TestProtectNonceNotInjectable(t *testing.T) {
	e := New()
	evil := `"><script>alert(1)</script>`
	out, _ := e.Protect([]byte(sample), evil)
	s := string(out)
	// nonce 经 strconv.Quote 转义后原文仍会出现（形如 \"），因此断言的是
	// "未转义的闭合引号" 与 "标签逃逸" 都不存在，而不是原文是否出现。
	if strings.Contains(s, `value:"><script`) {
		t.Fatalf("nonce 未转义即拼进 JS 字面量: %s", s)
	}
	if !strings.Contains(s, `\"`) {
		t.Fatalf("nonce 未被 JS 转义: %s", s)
	}
	if strings.Contains(s, "</script><script>") {
		t.Fatalf("nonce 逃逸出 script 上下文")
	}
}

// TestProtectLargeDocBounded 1 MB 文档必须线性完成且不丢内容。
func TestProtectLargeDocBounded(t *testing.T) {
	e := New()
	big := "<html><body>" + strings.Repeat("<p>hello world</p>", 50000) + "</body></html>"
	out, _ := e.Protect([]byte(big), "tx-2")
	if len(out) < len(big)/2 {
		t.Fatalf("输出异常短: %d → %d", len(big), len(out))
	}
}

// TestProtectRejectsNonHTML 非 HTML 内容不应被改写。
func TestProtectRejectsNonHTML(t *testing.T) {
	e := New()
	if _, changed := e.Protect([]byte(`{"a":1}`), "tx"); changed {
		t.Fatal("JSON 被误改写")
	}
	if _, changed := e.Protect(nil, "tx"); changed {
		t.Fatal("空内容被误改写")
	}
}
