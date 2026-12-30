package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func baseConfig() *Config {
	c := Default()
	c.Sites = []Site{{
		ID:       "s1",
		Name:     "app.test",
		Domains:  []string{"app.test"},
		Upstream: "http://127.0.0.1:9000",
		Mode:     ModeBlock,
	}}
	return c
}

// TestDecodeRejectsUnknownField guards requirement 5: a misspelled key must be
// an error, otherwise a hardening switch silently does nothing.
func TestDecodeRejectsUnknownField(t *testing.T) {
	_, err := Decode([]byte(`{"sites":[{"name":"a","upstream":"http://127.0.0.1:1","pasword":"x"}]}`))
	if err == nil {
		t.Fatal("未知字段未被拒绝")
	}
	if !strings.Contains(err.Error(), "未知配置字段") || !strings.Contains(err.Error(), "pasword") {
		t.Fatalf("错误信息不合规: %v", err)
	}

	// 顶层未知字段同样必须报错。
	if _, err := Decode([]byte(`{"admins":{}}`)); err == nil ||
		!strings.Contains(err.Error(), "未知配置字段") {
		t.Fatalf("顶层未知字段未被拒绝: %v", err)
	}
}

func TestDecodeRejectsTrailingGarbage(t *testing.T) {
	if _, err := Decode([]byte(`{"sites":[]} {"more":1}`)); err == nil {
		t.Fatal("尾部多余内容未被拒绝")
	}
}

func TestDecodeRoundTrip(t *testing.T) {
	want := baseConfig()
	b, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decode(b)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if len(got.Sites) != 1 || got.Sites[0].Upstream != want.Sites[0].Upstream {
		t.Fatalf("站点未正确还原: %+v", got.Sites)
	}
	if got.Server.ReadTimeout != 30 || got.Server.MaxHeaderBytes != 32<<10 {
		t.Errorf("默认值未落地: %+v", got.Server)
	}
}

func TestDefaultBodyLimitUsesFusionContractAndPreservesOverrides(t *testing.T) {
	if got := Default().Rules.BodyLimit; got != DefaultBodyLimit {
		t.Fatalf("default body inspection limit=%d; want %d", got, 8<<20)
	}

	const site = `"sites":[{"id":"s1","name":"app.test","domains":["app.test"],"upstream":"http://127.0.0.1:9000","mode":"block"}]`
	for _, tc := range []struct {
		name, rules string
		want        int
		wantErr     bool
	}{
		{"omitted", `{}`, DefaultBodyLimit, false},
		{"zero", `{"body_limit":0}`, DefaultBodyLimit, false},
		{"explicit_lower", `{"body_limit":1048576}`, 1 << 20, false},
		{"explicit_custom", `{"body_limit":2097152}`, 2 << 20, false},
		{"negative", `{"body_limit":-1}`, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := []byte(`{` + site + `,"rules":` + tc.rules + `}`)
			got, err := Decode(data)
			if tc.wantErr {
				if err == nil {
					t.Fatal("negative body limit unexpectedly accepted")
				}
				return
			}
			if err != nil {
				t.Fatalf("Decode: %v", err)
			}
			if got.Rules.BodyLimit != tc.want {
				t.Fatalf("decoded body inspection limit=%d; want %d", got.Rules.BodyLimit, tc.want)
			}
		})
	}
}

// TestValidateUpstream covers requirement 5: only dialable http/https targets.
func TestValidateUpstream(t *testing.T) {
	bad := []string{
		"",
		"file:///etc/passwd",
		"gopher://127.0.0.1:6379/_INFO",
		"dict://127.0.0.1:11211",
		"unix:///run/app.sock",
		"http://",
		"https://",
		"127.0.0.1:9000",
		"http://host:99999",
		"http://host/#frag",
		"http://ho st:80",
	}
	for _, u := range bad {
		if err := ValidateUpstream(u); err == nil {
			t.Errorf("%q 应被拒绝", u)
		}
	}
	for _, u := range []string{
		"http://127.0.0.1:9000",
		"https://backend.internal:8443",
		"http://[::1]:8080",
		"http://app.local",
	} {
		if err := ValidateUpstream(u); err != nil {
			t.Errorf("%q 应通过: %v", u, err)
		}
	}
}

func TestValidateRejectsEmptySites(t *testing.T) {
	c := baseConfig()
	c.Sites = nil
	err := Validate(c)
	if err == nil || !strings.Contains(err.Error(), "至少需要配置一个受保护站点") {
		t.Fatalf("空 sites 未被拒绝: %v", err)
	}
}

func TestValidateRejectsListenerPortConflict(t *testing.T) {
	c := baseConfig()
	c.Server.HTTPListen = "0.0.0.0:18080"
	c.Server.HTTPSListen = "127.0.0.1:18080"
	err := Validate(c)
	if err == nil || !strings.Contains(err.Error(), "同一端口") {
		t.Fatalf("端口冲突未被拒绝: %v", err)
	}

	// 数据面与管理面撞端口也要拦。
	c = baseConfig()
	c.Server.HTTPListen = "0.0.0.0:18080"
	c.Server.HTTPSListen = "0.0.0.0:18443"
	c.Admin.Listen = "127.0.0.1:18080"
	if err := Validate(c); err == nil || !strings.Contains(err.Error(), "同一端口") {
		t.Fatalf("admin 与数据面端口冲突未被拒绝: %v", err)
	}
}

func TestValidateRejectsNegativeCC(t *testing.T) {
	c := baseConfig()
	c.CC.RPS = -1
	err := Validate(c)
	if err == nil || !strings.Contains(err.Error(), "不能为负数") {
		t.Fatalf("负数 rps 未被拒绝: %v", err)
	}

	c = baseConfig()
	c.Sites[0].CC.Burst = -5
	if err := Validate(c); err == nil || !strings.Contains(err.Error(), "不能为负数") {
		t.Fatalf("负数 burst 未被拒绝: %v", err)
	}
}

func TestValidateRejectsDuplicateDomain(t *testing.T) {
	c := baseConfig()
	c.Sites = append(c.Sites, Site{
		ID: "s2", Name: "other", Domains: []string{"app.test"},
		Upstream: "http://127.0.0.1:9001", Mode: ModeBlock,
	})
	if err := Validate(c); err == nil || !strings.Contains(err.Error(), "占用") {
		t.Fatalf("重复域名未被拒绝: %v", err)
	}
}

// TestTemplateHasNoShippedCredentials keeps the old Fbiwaf@2026 / fixed-secret
// defaults from creeping back in.
func TestTemplateHasNoShippedCredentials(t *testing.T) {
	if Default().Admin.Password != "" || Default().Admin.Secret != "" {
		t.Fatal("默认配置仍带内置口令")
	}
	p := filepath.Join(t.TempDir(), "config.json")
	if err := WriteDefault(p); err != nil {
		t.Fatalf("WriteDefault: %v", err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, banned := range []string{"Fbiwaf@2026", "请改我", "admin123"} {
		if strings.Contains(string(b), banned) {
			t.Errorf("模板含内置凭据片段 %q", banned)
		}
	}
	if !strings.Contains(string(b), `"password": ""`) || !strings.Contains(string(b), `"secret": ""`) {
		t.Error("模板应留空 password/secret 供运维填写")
	}
	// 模板故意不带站点，直接加载必须失败并指出原因。
	if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "至少需要配置一个受保护站点") {
		t.Fatalf("模板被当成可运行配置: %v", err)
	}
}

// TestSaveIsAtomicAndPrivate checks complete replacement and cleanup on every
// platform, plus POSIX 0600/0700 modes where those permission bits are supported.
func TestSaveIsAtomicAndPrivate(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "etc")
	p := filepath.Join(dir, "config.json")
	c := baseConfig()
	c.Admin.User = "ops"
	if err := Save(c, p); err != nil {
		t.Fatalf("Save: %v", err)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("配置文件权限 %o，期望 600", fi.Mode().Perm())
	}
	di, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && di.Mode().Perm() != 0o700 {
		t.Errorf("配置目录权限 %o，期望 700", di.Mode().Perm())
	}
	checkSaved := func(want string) {
		t.Helper()
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		var got Config
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatalf("saved configuration is incomplete: %v", err)
		}
		if got.Admin.User != want || len(got.Sites) != 1 || got.Sites[0].ID != c.Sites[0].ID {
			t.Fatalf("saved configuration content differs: user=%q sites=%+v", got.Admin.User, got.Sites)
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 1 || entries[0].Name() != "config.json" {
			t.Fatalf("atomic save left unexpected files: %v", entries)
		}
	}
	checkSaved("ops")
	c.Admin.User = "replacement-ops"
	if err := Save(c, p); err != nil {
		t.Fatalf("replace existing configuration: %v", err)
	}
	checkSaved("replacement-ops")
}
