package semantic

import (
	"net/http"
	"strings"
	"testing"
)

// TestSmugglingBodyDetectsRequestLine 请求体内嵌第二个请求行必须识别。
func TestSmugglingBodyDetectsRequestLine(t *testing.T) {
	body := []byte("GET /admin HTTP/1.1\r\nHost: internal\r\n\r\n")
	if evid, ok := SmugglingBody(true, body); !ok {
		t.Fatalf("未识别走私请求体: %q", evid)
	} else if !strings.Contains(strings.ToUpper(evid), "HTTP/1.1") {
		t.Fatalf("证据未包含请求行: %q", evid)
	}
	// 普通表单不应命中
	if _, ok := SmugglingBody(false, []byte("a=1&b=2")); ok {
		t.Fatal("普通请求体被误判为走私")
	}
}

// TestCheckProtocolCRLF URI 中的 CRLF 必须被协议层发现。
func TestCheckProtocolCRLF(t *testing.T) {
	hdr := http.Header{}
	hdr.Set("Host", "demo.local")
	fs := CheckProtocol(hdr, "GET", "/a%0d%0aSet-Cookie:%20x=1", "demo.local")
	if len(fs) == 0 {
		t.Fatal("未发现 CRLF 注入")
	}
	// 正常 URI 不应命中协议层
	if fs := CheckProtocol(hdr, "GET", "/index.html?x=1", "demo.local"); len(fs) > 0 {
		t.Fatalf("正常请求被误判: %+v", fs)
	}
}

// TestAnalyzeTextNoFalsePositiveOnChinese 中文正常文本不得触发注入语义。
func TestAnalyzeTextNoFalsePositiveOnChinese(t *testing.T) {
	hdr := http.Header{}
	for _, s := range []string{
		"客户名称：北京某某科技有限公司",
		"订单号 2024-0001，金额 1,200.00 元",
		"备注：请在工作日 9:00 前联系",
		"SELECT 语句应该这样写吗？",
	} {
		if fs := AnalyzeText(s, hdr); len(fs) > 0 {
			t.Errorf("中文文本误报: %q → %+v", s, fs)
		}
	}
}

// TestAnalyzeTextDetectsAttack 经典攻击载荷必须命中。
func TestAnalyzeTextDetectsAttack(t *testing.T) {
	hdr := http.Header{}
	for _, s := range []string{
		"1' or '1'='1",
		"1/**/or/**/1=1",
		"UNION/**/SELECT/**/password/**/FROM/**/users",
		"select * from t where id=1 and (select 1 from pg_sleep(5))",
	} {
		if fs := AnalyzeText(s, hdr); len(fs) == 0 {
			t.Errorf("攻击载荷未被识别: %q", s)
		}
	}
}
