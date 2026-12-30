package site

import (
	"encoding/base64"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"fbiwaf/internal/config"
)

func TestTamperVerdicts(t *testing.T) {
	dir := t.TempDir()
	tp, err := OpenTamper(filepath.Join(dir, "baseline.json"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	body := []byte("<html>hello</html>")

	if v := tp.Check("/index.html", body, false); v != TamperNew {
		t.Fatalf("首次应为 new，得到 %v", v)
	}
	if err := tp.Approve("/index.html", body); err != nil {
		t.Fatalf("approve: %v", err)
	}
	if v := tp.Check("/index.html", body, false); v != TamperOK {
		t.Fatalf("登记后应为 ok，得到 %v", v)
	}
	if v := tp.Check("/index.html", []byte("<html>pwned</html>"), false); v != TamperModified {
		t.Fatalf("内容变化应为 modified，得到 %v", v)
	}
	if v := tp.Check("/index.html", []byte("anything"), true); v != TamperSkipped {
		t.Fatalf("压缩响应应为 skipped，得到 %v", v)
	}
}

func TestTamperPersists(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "sub", "baseline.json")
	tp, err := OpenTamper(file)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := tp.Approve("/a.js", []byte("var a=1")); err != nil {
		t.Fatalf("approve: %v", err)
	}
	// POSIX permissions must be 0600; Windows exposes ACLs rather than these bits.
	st, err := os.Stat(file)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if perm := st.Mode().Perm(); runtime.GOOS != "windows" && perm != 0o600 {
		t.Fatalf("基线文件权限应为 0600，实际 %o", perm)
	}
	// 重新载入后仍能判定
	tp2, err := OpenTamper(file)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if v := tp2.Check("/a.js", []byte("var a=1"), false); v != TamperOK {
		t.Fatalf("重载后应为 ok，得到 %v", v)
	}
	if v := tp2.Check("/a.js", []byte("var a=2"), false); v != TamperModified {
		t.Fatalf("重载后改动应为 modified，得到 %v", v)
	}
}

func TestSafeFileName(t *testing.T) {
	cases := map[string]string{
		"../../etc/passwd": ".._.._etc_passwd",
		"站点A":              "__A",
		"":                 "default",
		"demo-1_ok":        "demo-1_ok",
	}
	for in, want := range cases {
		if got := safeFileName(in); got != want {
			t.Fatalf("safeFileName(%q)=%q，期望 %q", in, got, want)
		}
	}
}

func TestPickSiteNoImplicitFallback(t *testing.T) {
	r := &Runtime{sites: []*Site{{Cfg: config.Site{Name: "demo", Domains: []string{"demo.local"}}}}}
	if s := r.PickSite("evil.example.com"); s != nil {
		t.Fatalf("未匹配站点应返回 nil，实际返回 %q", s.Cfg.Name)
	}
	if s := r.PickSite("demo.local"); s == nil {
		t.Fatal("精确域名应匹配")
	}
	r2 := &Runtime{sites: []*Site{{Cfg: config.Site{Name: "any", Domains: []string{"*"}}}}}
	if s := r2.PickSite("whatever.tld"); s == nil || s.Cfg.Name != "any" {
		t.Fatal("声明 * 的站点应兜底")
	}
}

func TestMisdirectedHostRejected(t *testing.T) {
	r := &Runtime{sites: []*Site{{Cfg: config.Site{Name: "demo", Domains: []string{"demo.local"}}}}}
	w := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "http://evil.example.com/", nil)
	r.ServeHTTP(w, req)
	if w.Code != 421 {
		t.Fatalf("未知 Host 应 421，实际 %d", w.Code)
	}
}

func TestLinkCryptRejectsNonHTTP(t *testing.T) {
	const testSecret = "unit-test-linkcrypt-secret-key"
	r := &Runtime{
		cfg:   &config.Config{Admin: config.Admin{Secret: testSecret}},
		sites: []*Site{{Cfg: config.Site{ID: "demo", Name: "demo", Domains: []string{"*"}, LinkCrypt: true}}},
	}
	for _, raw := range []string{"javascript:alert(1)", "data:text/html,<script>alert(1)</script>", "file:///etc/passwd"} {
		enc := b64(raw)
		signed := signLinkCryptMAC(testSecret, "demo", enc) + "." + enc
		w := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "http://x/.fbiwaf/go/"+signed, nil)
		r.ServeHTTP(w, req)
		if w.Code != 400 {
			t.Fatalf("%q 应 400，实际 %d", raw, w.Code)
		}
	}
	// 未签名任意外部 URL 必须被拒绝（防 Open Redirect）
	wUnsigned := httptest.NewRecorder()
	r.ServeHTTP(wUnsigned, httptest.NewRequest("GET", "http://x/.fbiwaf/go/"+b64("https://evil.example.com/"), nil))
	if wUnsigned.Code != 400 {
		t.Fatalf("未签名链接应 400，实际 %d", wUnsigned.Code)
	}
	// 合法签名 https 目标必须 302
	okEnc := b64("https://cdn.example.com/a.css")
	okSigned := signLinkCryptMAC(testSecret, "demo", okEnc) + "." + okEnc
	w := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "http://x/.fbiwaf/go/"+okSigned, nil)
	r.ServeHTTP(w, req)
	if w.Code != 302 {
		t.Fatalf("合法签名链接应 302，实际 %d", w.Code)
	}
	if loc := w.Header().Get("Location"); !strings.HasPrefix(loc, "https://cdn.example.com/") {
		t.Fatalf("Location 不正确: %q", loc)
	}
}

func b64(s string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(s))
}
