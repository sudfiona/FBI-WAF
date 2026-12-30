package main

import (
	"bytes"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"fbiwaf/internal/admin"
	"fbiwaf/internal/audit"
	"fbiwaf/internal/cc"
	"fbiwaf/internal/config"
	"fbiwaf/internal/rules"
)

// strongPass is a lab passphrase that satisfies the startup gate: 20 chars,
// not in the weak-password table, not a placeholder.
const strongPass = "Q7-lab-Passphrase-9f"

// exampleSecret is the value shipped in tools/config.json and used to fail the
// gate on purpose.
const exampleSecret = "0b6f3a5c19d84e2fa7c3b5d19e8f7a2c4d6e8f0a1b3c5d7e9f1a3b5c7d9e1f3a"

// fakeRuntime satisfies admin.Runtime with a fixed config; the console only
// needs Config() for the endpoints exercised here.
type fakeRuntime struct {
	cfg      *config.Config
	log      *audit.Logger
	reloaded int
}

func (f *fakeRuntime) Reload(c *config.Config)             { f.cfg = c; f.reloaded++ }
func (f *fakeRuntime) Config() *config.Config              { return f.cfg }
func (f *fakeRuntime) Engine() *rules.Engine               { return nil }
func (f *fakeRuntime) Log() *audit.Logger                  { return f.log }
func (f *fakeRuntime) CCStats() (int64, int64, int64, int) { return 0, 0, 0, 0 }
func (f *fakeRuntime) BanIP(string, int) error             { return nil }
func (f *fakeRuntime) CCBans() []cc.BanInfo                { return nil }
func (f *fakeRuntime) Unban(string) bool                   { return false }

func validConfig(t *testing.T) *config.Config {
	t.Helper()
	c := config.Default()
	c.Server.HTTPListen = "127.0.0.1:18080"
	c.Server.HTTPSListen = "127.0.0.1:18443"
	c.Server.AdminListen = ""
	c.Admin.Listen = "127.0.0.1:18081"
	c.Sites = []config.Site{{
		ID:       "s1",
		Name:     "app.test",
		Domains:  []string{"app.test"},
		Upstream: "http://127.0.0.1:9000",
		Mode:     config.ModeBlock,
	}}
	return c
}

func bcryptAdmin(t *testing.T) config.Admin {
	t.Helper()
	h, err := admin.HashPassword(strongPass, 10)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	sec, err := config.GenerateSecret()
	if err != nil {
		t.Fatalf("GenerateSecret: %v", err)
	}
	return config.Admin{
		Listen:   "127.0.0.1:18081",
		User:     "ops",
		Password: h,
		Secret:   sec,
	}
}

// TestStartupGateRejectsDefaultCredentials covers requirement 1: shipped or
// placeholder credentials must abort the boot instead of serving an admin
// console with a well-known password.
func TestStartupGateRejectsDefaultCredentials(t *testing.T) {
	sec, err := config.GenerateSecret()
	if err != nil {
		t.Fatalf("GenerateSecret: %v", err)
	}
	good := bcryptAdmin(t)

	cases := []struct {
		name string
		mut  func(*config.Admin)
		want string
	}{
		{"空密码", func(a *config.Admin) { a.Password = "" }, "admin.password"},
		{"占位密码请改我", func(a *config.Admin) { a.Password = "请改我"; a.AllowPlain = true }, "admin.password"},
		{"弱口令 admin", func(a *config.Admin) { a.Password = "admin"; a.AllowPlain = true }, "admin.password"},
		{"文档示例密码", func(a *config.Admin) { a.Password = "Fbiwaf@2026"; a.AllowPlain = true }, "admin.password"},
		{"明文未放行", func(a *config.Admin) { a.Password = strongPass; a.AllowPlain = false }, "admin.password"},
		{"空 secret", func(a *config.Admin) { a.Secret = "" }, "admin.secret"},
		{"示例 secret", func(a *config.Admin) { a.Secret = exampleSecret }, "admin.secret"},
		{"短 secret", func(a *config.Admin) { a.Secret = "short" }, "admin.secret"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validConfig(t)
			cfg.Admin = good
			cfg.Admin.Secret = sec
			tc.mut(&cfg.Admin)
			err := startupGate(cfg)
			if err == nil {
				t.Fatalf("期望拒绝启动，实际通过")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("错误信息 %q 未提到 %q", err.Error(), tc.want)
			}
		})
	}

	t.Run("合法 bcrypt 配置放行", func(t *testing.T) {
		cfg := validConfig(t)
		cfg.Admin = good
		if err := startupGate(cfg); err != nil {
			t.Fatalf("应通过安全门: %v", err)
		}
	})
}

// TestStartupGateBcrypt covers requirement 1's encrypted-credential-first rule
// (military-grade $fbi-mil$v1$ Argon2id+Pepper+AES-256-GCM and legacy bcrypt).
func TestStartupGateBcrypt(t *testing.T) {
	cfg := validConfig(t)
	cfg.Admin = bcryptAdmin(t)
	if !admin.IsMilitaryHash(cfg.Admin.Password) || !admin.IsSecurePasswordHash(cfg.Admin.Password) {
		t.Fatalf("期望军工级加密凭据 ($fbi-mil$v1$)，得到 %q", cfg.Admin.Password)
	}
	if err := startupGate(cfg); err != nil {
		t.Fatalf("军工级加密配置应通过: %v", err)
	}
	if !admin.VerifyPassword(cfg.Admin.Password, strongPass) {
		t.Fatal("正确密码校验失败")
	}
	if admin.VerifyPassword(cfg.Admin.Password, strongPass+"x") {
		t.Fatal("错误密码被放行")
	}

	// Legacy bcrypt hash remains accepted by startup gate for smooth migration.
	cfg.Admin.Password = "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
	if err := startupGate(cfg); err != nil {
		t.Fatalf("兼容旧版 bcrypt 配置应通过: %v", err)
	}

	// 明文只在 allow_plain 时才允许，且必须够长。
	cfg.Admin.Password = strongPass
	cfg.Admin.AllowPlain = true
	if err := startupGate(cfg); err != nil {
		t.Fatalf("allow_plain 明文应通过: %v", err)
	}
	cfg.Admin.Password = "short-pass"
	if err := startupGate(cfg); err == nil {
		t.Fatal("过短明文被放行")
	}
}

func newAdminHandler(t *testing.T, cfg *config.Config) http.Handler {
	t.Helper()
	rt := &fakeRuntime{cfg: cfg}
	return admin.New(rt, cfg, filepath.Join(t.TempDir(), "config.json")).Handler()
}

func do(handler http.Handler, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

// TestAdminAuthConstantTimePaths covers requirement 2's comparison path: a
// wrong username and a wrong password must be indistinguishable, and both
// credential halves are always evaluated.
func TestAdminAuthConstantTimePaths(t *testing.T) {
	cfg := validConfig(t)
	cfg.Admin = bcryptAdmin(t)
	h := newAdminHandler(t, cfg)

	req := httptest.NewRequest(http.MethodGet, "/api/sites", nil)
	rec := do(h, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("无凭据应为 401，得到 %d", rec.Code)
	}
	if rec.Header().Get("WWW-Authenticate") == "" {
		t.Error("401 应带 WWW-Authenticate")
	}
	baseline := rec.Body.String()

	// 用户名正确、密码错误
	req = httptest.NewRequest(http.MethodGet, "/api/sites", nil)
	req.SetBasicAuth(cfg.Admin.User, "definitely-wrong")
	wrongPass := do(h, req)
	if wrongPass.Code != http.StatusUnauthorized {
		t.Fatalf("错误密码应为 401，得到 %d", wrongPass.Code)
	}

	// 用户名错误、密码正确
	req = httptest.NewRequest(http.MethodGet, "/api/sites", nil)
	req.SetBasicAuth("someone-else", strongPass)
	wrongUser := do(h, req)
	if wrongUser.Code != http.StatusUnauthorized {
		t.Fatalf("错误用户名应为 401，得到 %d", wrongUser.Code)
	}

	if wrongPass.Body.String() != wrongUser.Body.String() {
		t.Fatalf("用户名错误与密码错误的响应体不同：%q vs %q",
			wrongUser.Body.String(), wrongPass.Body.String())
	}
	if wrongPass.Body.String() != baseline {
		t.Errorf("未认证与认证失败的响应体不同，可能泄漏用户名存在性")
	}

	req = httptest.NewRequest(http.MethodGet, "/api/sites", nil)
	req.SetBasicAuth(cfg.Admin.User, strongPass)
	ok := do(h, req)
	if ok.Code != http.StatusOK {
		t.Fatalf("正确凭据应为 200，得到 %d: %s", ok.Code, ok.Body.String())
	}
	if !strings.Contains(ok.Body.String(), "app.test") {
		t.Errorf("站点列表缺内容: %s", ok.Body.String())
	}
}

// TestAdminAuthRateLimit covers requirement 2: 10 failures/minute per IP, then
// 429.
func TestAdminAuthRateLimit(t *testing.T) {
	cfg := validConfig(t)
	cfg.Admin = bcryptAdmin(t)
	h := newAdminHandler(t, cfg)

	for i := 0; i < 10; i++ {
		req := httptest.NewRequest(http.MethodGet, "/api/sites", nil)
		req.SetBasicAuth(cfg.Admin.User, "bad-password")
		if rec := do(h, req); rec.Code != http.StatusUnauthorized {
			t.Fatalf("第 %d 次失败应为 401，得到 %d", i+1, rec.Code)
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/api/sites", nil)
	req.SetBasicAuth(cfg.Admin.User, "bad-password")
	rec := do(h, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("第 11 次应为 429，得到 %d", rec.Code)
	}
	if rec.Header().Get("Retry-After") != "60" {
		t.Errorf("429 应带 Retry-After: 60，得到 %q", rec.Header().Get("Retry-After"))
	}

	// 限速生效后，正确凭据同样被挡（先判限速再判口令）。
	req = httptest.NewRequest(http.MethodGet, "/api/sites", nil)
	req.SetBasicAuth(cfg.Admin.User, strongPass)
	if rec := do(h, req); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("超限后正确凭据也应 429，得到 %d", rec.Code)
	}
}

// TestAdminHardening covers requirement 2: healthz without auth, security
// headers, no CORS, JSON content type and the 1 MiB body cap.
func TestAdminHardening(t *testing.T) {
	cfg := validConfig(t)
	cfg.Admin = bcryptAdmin(t)
	h := newAdminHandler(t, cfg)

	rec := do(h, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/healthz 免鉴权应为 200，得到 %d", rec.Code)
	}
	hd := rec.Header()
	if hd.Get("X-Content-Type-Options") != "nosniff" {
		t.Error("缺少 X-Content-Type-Options: nosniff")
	}
	if hd.Get("Cache-Control") != "no-store" {
		t.Error("缺少 Cache-Control: no-store")
	}
	if hd.Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("默认不应放开 CORS，得到 %q", hd.Get("Access-Control-Allow-Origin"))
	}
	if hd.Get("Access-Control-Allow-Credentials") != "" {
		t.Error("默认不应返回 Access-Control-Allow-Credentials")
	}

	// 非 JSON 的 POST 直接 415。
	req := httptest.NewRequest(http.MethodPost, "/api/ban", strings.NewReader(`{"ip":"1.2.3.4"}`))
	req.SetBasicAuth(cfg.Admin.User, strongPass)
	if rec := do(h, req); rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("非 JSON POST 应为 415，得到 %d", rec.Code)
	}

	// 超过 1 MiB 的 JSON body 413（payload 必须是合法 JSON，否则先被判为语法错误）。
	big := []byte(`{"ip":"` + strings.Repeat("a", 2<<20) + `"}`)
	req = httptest.NewRequest(http.MethodPost, "/api/ban", bytes.NewReader(big))
	req.Header.Set("Content-Type", "application/json")
	req.SetBasicAuth(cfg.Admin.User, strongPass)
	if rec := do(h, req); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("超限 body 应为 413，得到 %d: %s", rec.Code, rec.Body.String())
	}

	// The login shell is public and contains no live configuration. API data
	// remains protected (also covered by TestAdminAuthConstantTimePaths).
	for _, path := range []string{"/", "/index.html", "/console-assets/app.js"} {
		rec = do(h, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("public shell %s: got %d", path, rec.Code)
		}
		for _, sensitive := range []string{"app.test", cfg.Admin.Password, cfg.Admin.Secret, strongPass} {
			if sensitive != "" && strings.Contains(rec.Body.String(), sensitive) {
				t.Fatalf("public shell %s contains live configuration or credentials", path)
			}
		}
	}
	rec = do(h, httptest.NewRequest(http.MethodGet, "/api/sites", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("API without credentials: got %d, want 401", rec.Code)
	}
	// Unknown shell assets/routes return 404 without exposing any API data.
	rec = do(h, httptest.NewRequest(http.MethodGet, "/definitely-not-here", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("未知 shell 路径应为 404，得到 %d", rec.Code)
	}
}

// TestRecoverTo500 covers requirement 3: a panic yields 500 and never leaks the
// stack to the client.
func TestRecoverTo500(t *testing.T) {
	h := recoverTo500(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("boom-secret-detail")
	}), nil)

	rec := do(h, httptest.NewRequest(http.MethodGet, "http://app.test/x", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("panic 应返回 500，得到 %d", rec.Code)
	}
	body := rec.Body.String()
	if strings.Contains(body, "boom-secret-detail") || strings.Contains(body, "goroutine") {
		t.Fatalf("响应体泄漏了 panic 内容: %q", body)
	}
}

// TestTLSHardening covers requirement 4: TLS floor, no RC4/3DES, RSA-3072
// self-signed fallback with restrictive file modes.
func TestTLSHardening(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "certs")
	certFile, keyFile, err := ensureSelfSigned(dir, "app.test")
	if err != nil {
		t.Fatalf("ensureSelfSigned: %v", err)
	}
	if !fileExists(certFile) || !fileExists(keyFile) {
		t.Fatal("自签证书文件缺失")
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(keyFile); err != nil {
			t.Fatal(err)
		} else if perm := fi.Mode().Perm(); perm&0o077 != 0 {
			t.Errorf("私钥权限过宽: %o", perm)
		}
		if fi, err := os.Stat(dir); err != nil {
			t.Fatal(err)
		} else if perm := fi.Mode().Perm(); perm&0o077 != 0 {
			t.Errorf("证书目录权限过宽: %o", perm)
		}
	}

	// 第二次调用必须复用，不能换掉正在用的证书。
	first, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ensureSelfSigned(dir, "other.test"); err != nil {
		t.Fatalf("第二次 ensureSelfSigned: %v", err)
	}
	second, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Error("已存在的自签证书被覆盖")
	}

	cfg := validConfig(t)
	tlsCfg, err := buildTLSConfig(cfg, t.TempDir())
	if err != nil {
		t.Fatalf("buildTLSConfig: %v", err)
	}
	if tlsCfg.MinVersion != tls.VersionTLS12 {
		t.Fatalf("MinVersion 应为 TLS1.2，得到 %x", tlsCfg.MinVersion)
	}
	for _, id := range tlsCfg.CipherSuites {
		name := tls.CipherSuiteName(id)
		if strings.Contains(name, "RC4") || strings.Contains(name, "3DES") || strings.Contains(name, "_CBC_") {
			t.Errorf("套件列表含弱套件: %s", name)
		}
	}
	if tlsCfg.GetCertificate == nil {
		t.Fatal("缺少 SNI 证书选择器")
	}
	cert, err := tlsCfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "unknown.test"})
	if err != nil || cert == nil {
		t.Fatalf("未知 SNI 应回退到自签证书: %v", err)
	}
}
