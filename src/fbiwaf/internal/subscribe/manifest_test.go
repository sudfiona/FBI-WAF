package subscribe

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// validManifest returns a manifest body that must parse cleanly. Four items, one
// per accepted kind, with "lists" used as the blacklist alias on purpose.
func validManifest() []byte {
	return []byte(`{
	  "version": "2026.12.14-1",
	  "generatedAt": "2026-12-14T12:00:00Z",
	  "channel": "stable",
	  "items": [
	    {"id":"rules-20-attack","kind":"rules","url":"rules/20-attack.conf","sha256":"` + strings.Repeat("a", 64) + `","size":2048},
	    {"id":"semantic-features","kind":"semantic","url":"https://feed.example.com/semantic.json","sha256":"` + strings.Repeat("b", 64) + `","size":512},
	    {"id":"ip-lists","kind":"lists","url":"/etc/fbiwaf/lists.txt","sha256":"` + strings.Repeat("c", 64) + `","size":64},
	    {"id":"challenge-pool","kind":"challenge","url":"file:///opt/feed/challenge.json","sha256":"` + strings.Repeat("d", 64) + `","size":4096}
	  ]
	}`)
}

func TestParseManifestOK(t *testing.T) {
	m, err := ParseManifest(validManifest())
	if err != nil {
		t.Fatalf("期望解析成功，得到错误: %v", err)
	}
	if m.Version != "2026.12.14-1" {
		t.Fatalf("version = %q", m.Version)
	}
	if m.Channel != "stable" {
		t.Fatalf("channel = %q", m.Channel)
	}
	if len(m.Items) != 4 {
		t.Fatalf("items = %d，期望 4", len(m.Items))
	}
	if got, ok := m.KindByID("ip-lists"); !ok || got != KindBlacklist {
		t.Fatalf("lists 别名未映射到 blacklist: %v %v", got, ok)
	}
	if !m.GeneratedAt.Equal(time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)) {
		t.Fatalf("generatedAt = %s", m.GeneratedAt)
	}
	ids := m.IDs()
	if len(ids) != 4 || ids[0] != "challenge-pool" {
		t.Fatalf("IDs() = %v", ids)
	}
}

func TestParseManifestDefaultsChannel(t *testing.T) {
	body := strings.Replace(string(validManifest()), `"channel": "stable",`, ``, 1)
	m, err := ParseManifest([]byte(body))
	if err != nil {
		t.Fatalf("期望解析成功: %v", err)
	}
	if m.Channel != DefaultChannel {
		t.Fatalf("channel = %q，期望 %q", m.Channel, DefaultChannel)
	}
}

func TestParseManifestRejects(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{"空内容", "   ", "内容为空"},
		{"未知字段", `{"version":"2026.12.14-1","generatedAt":"2026-12-14T12:00:00Z","items":[],"extra":1}`, "unknown field"},
		{"缺version", `{"generatedAt":"2026-12-14T12:00:00Z","items":[{"id":"a","kind":"rules","url":"a","sha256":"` + strings.Repeat("a", 64) + `","size":1}]}`, "缺少字段 version"},
		{"版本格式", `{"version":"v1.2","generatedAt":"2026-12-14T12:00:00Z","items":[{"id":"a","kind":"rules","url":"a","sha256":"` + strings.Repeat("a", 64) + `","size":1}]}`, "YYYY.MM.DD-N"},
		{"虚假日期", `{"version":"2026.02.30-1","generatedAt":"2026-12-14T12:00:00Z","items":[{"id":"a","kind":"rules","url":"a","sha256":"` + strings.Repeat("a", 64) + `","size":1}]}`, "不是有效日期"},
		{"时间格式", `{"version":"2026.12.14-1","generatedAt":"2026-12-14 12:00:00","items":[{"id":"a","kind":"rules","url":"a","sha256":"` + strings.Repeat("a", 64) + `","size":1}]}`, "RFC3339"},
		{"空items", `{"version":"2026.12.14-1","generatedAt":"2026-12-14T12:00:00Z","items":[]}`, "列表为空"},
		{"坏kind", `{"version":"2026.12.14-1","generatedAt":"2026-12-14T12:00:00Z","items":[{"id":"a","kind":"shellcode","url":"a","sha256":"` + strings.Repeat("a", 64) + `","size":1}]}`, "kind"},
		{"坏id", `{"version":"2026.12.14-1","generatedAt":"2026-12-14T12:00:00Z","items":[{"id":"../etc","kind":"rules","url":"a","sha256":"` + strings.Repeat("a", 64) + `","size":1}]}`, "id"},
		{"坏sha", `{"version":"2026.12.14-1","generatedAt":"2026-12-14T12:00:00Z","items":[{"id":"a","kind":"rules","url":"a","sha256":"XYZ","size":1}]}`, "sha256"},
		{"size为0", `{"version":"2026.12.14-1","generatedAt":"2026-12-14T12:00:00Z","items":[{"id":"a","kind":"rules","url":"a","sha256":"` + strings.Repeat("a", 64) + `","size":0}]}`, "size"},
		{"路径穿越", `{"version":"2026.12.14-1","generatedAt":"2026-12-14T12:00:00Z","items":[{"id":"a","kind":"rules","url":"../../etc/passwd","sha256":"` + strings.Repeat("a", 64) + `","size":1}]}`, "越出"},
		{"重复id", `{"version":"2026.12.14-1","generatedAt":"2026-12-14T12:00:00Z","items":[{"id":"a","kind":"rules","url":"a","sha256":"` + strings.Repeat("a", 64) + `","size":1},{"id":"a","kind":"rules","url":"b","sha256":"` + strings.Repeat("b", 64) + `","size":1}]}`, "重复"},
		{"多文档", `{"version":"2026.12.14-1","generatedAt":"2026-12-14T12:00:00Z","items":[{"id":"a","kind":"rules","url":"a","sha256":"` + strings.Repeat("a", 64) + `","size":1}]} {}`, "多余内容"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseManifest([]byte(tc.body))
			if err == nil {
				t.Fatalf("期望报错，实际通过")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("错误信息 %q 不含 %q", err.Error(), tc.want)
			}
		})
	}
}

func TestParseManifestAggregatesErrors(t *testing.T) {
	body := `{"version":"bad","items":[{"id":"A B","kind":"nope","url":"","sha256":"1","size":-1}]}`
	_, err := ParseManifest([]byte(body))
	if err == nil {
		t.Fatal("期望报错")
	}
	msg := err.Error()
	for _, want := range []string{"version", "kind", "url", "sha256", "size", "generatedAt"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("聚合错误缺少 %q：%s", want, msg)
		}
	}
}

func TestCompareVersion(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"2026.12.14-1", "2026.12.14-2", -1},
		{"2026.12.14-2", "2026.12.14-1", 1},
		{"2026.12.14-1", "2026.12.14-1", 0},
		{"2026.12.13-9", "2026.12.14-1", -1},
		{"2026.12.14-10", "2026.12.14-9", 1},
	}
	for _, c := range cases {
		if got := CompareVersion(c.a, c.b); got != c.want {
			t.Fatalf("CompareVersion(%s,%s) = %d，期望 %d", c.a, c.b, got, c.want)
		}
	}
}

func TestValidateSource(t *testing.T) {
	ok := []string{"https://feed.example.com/manifest.json", "http://127.0.0.1:8080/m.json", "file:///opt/feed/manifest.json", "/opt/feed/manifest.json"}
	for _, s := range ok {
		if err := ValidateSource(s); err != nil {
			t.Fatalf("%q 期望合法: %v", s, err)
		}
	}
	bad := []string{"", "ftp://x/y", "https://", "relative/path.json"}
	for _, s := range bad {
		if err := ValidateSource(s); err == nil {
			t.Fatalf("%q 期望非法", s)
		}
	}
}

func TestLocalName(t *testing.T) {
	if got := (Item{ID: "rules-20-attack"}).LocalName(); got != "rules-20-attack" {
		t.Fatalf("LocalName = %q", got)
	}
}

func TestSignAndVerifyManifest(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	body := validManifest()

	sig, err := SignManifest(body, priv)
	if err != nil {
		t.Fatalf("签名失败: %v", err)
	}
	signed := withSignature(t, body, sig)

	if err := VerifyManifest(signed, pub); err != nil {
		t.Fatalf("验签失败: %v", err)
	}

	// A signature over a different manifest must not verify.
	other := withSignature(t, body, sig)
	tampered := strings.Replace(string(other), "2026.12.14-1", "2026.12.14-2", 1)
	if err := VerifyManifest([]byte(tampered), pub); err == nil {
		t.Fatal("篡改后的清单仍然验签通过")
	}

	// Missing signature is its own error, not a generic failure.
	if err := VerifyManifest(body, pub); err != ErrSignatureMissing {
		t.Fatalf("期望 ErrSignatureMissing，得到 %v", err)
	}

	// Wrong key must fail.
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := VerifyManifest(signed, otherPub); err == nil {
		t.Fatal("错误公钥验签通过")
	}
}

func TestCanonicalJSONStable(t *testing.T) {
	a, err := CanonicalJSON([]byte(`{"b":1,"a":{"y":2,"x":3},"signature":"zzz"}`))
	if err != nil {
		t.Fatal(err)
	}
	b, err := CanonicalJSON([]byte(`{ "a": {"x": 3, "y": 2}, "b": 1 }`))
	if err != nil {
		t.Fatal(err)
	}
	if string(a) != string(b) {
		t.Fatalf("规范化不稳定:\n%s\n%s", a, b)
	}
}

func TestParsePublicKey(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	raw := []byte(pub)
	if _, err := ParsePublicKey(raw); err != nil {
		t.Fatalf("原始 32 字节公钥应可解析: %v", err)
	}
	if _, err := ParsePublicKey([]byte("zz")); err == nil {
		t.Fatal("非法公钥应报错")
	}
}

// withSignature inserts a base64 signature member into a manifest body.
func withSignature(t *testing.T, body []byte, sig string) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatal(err)
	}
	m["signature"] = sig
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return out
}
