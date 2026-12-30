package config

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestNormalizeHotlinkOrigin(t *testing.T) {
	for _, tc := range []struct{ raw, want string }{
		{"HTTPS://Example.COM:443/", "https://example.com"},
		{"http://EXAMPLE.com:00080", "http://example.com"},
		{"https://example.com:08080", "https://example.com:8080"},
		{"http://192.0.2.1:80", "http://192.0.2.1"},
		{"https://[2001:0DB8:0:0::1]:443/", "https://[2001:db8::1]"},
		{"http://[::1]:8080", "http://[::1]:8080"},
		{"https://[::ffff:192.0.2.1]", "https://[::ffff:192.0.2.1]"},
		{"https://XN--BCHER-KVA.example", "https://xn--bcher-kva.example"},
		{"http://localhost", "http://localhost"},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			got, err := NormalizeHotlinkOrigin(tc.raw)
			if err != nil || got != tc.want {
				t.Fatalf("got %q, %v; want %q", got, err, tc.want)
			}
			if again, err := NormalizeHotlinkOrigin(got); err != nil || again != got {
				t.Fatalf("normalization not idempotent: %q, %v", again, err)
			}
		})
	}
	for _, raw := range []string{
		"", "https://", "//example.com", "example.com", "ftp://example.com", "https:example.com",
		"https://user@example.com", "https://user:pass@example.com", "https://@example.com",
		"https://example.com/page", "https://example.com//", "https://example.com/..",
		"https://example.com?", "https://example.com/?x=1", "https://example.com#", "https://example.com/#fragment",
		"https://%65xample.com", "https://example.com/%2f", "https://example.com\\evil",
		"https://example.com:", "https://example.com:0", "https://example.com:65536", "https://example.com:-1",
		"https://example.com:+80", "https://example.com:1e2", "https://example.com:99999999999999999999999999",
		"https://example.com:abc", "https://[::1]:", "https://[::1]:0", "https://2001:db8::1",
		"https://[invalid]", "https://[192.0.2.1]", "https://[fe80::1%25eth0]", "https://[fe80::1%eth0]",
		"https://.example.com", "https://example..com", "https://-example.com", "https://example-.com",
		"https://example.com.", "https://*.example.com", "https://example_com", "https://bücher.example",
		"https://127.1", "https://2130706433", "https://0x7f000001", "https://0177.0.0.1", "https://999.0.0.1",
		"https://example.123", "https://" + strings.Repeat("a", 64) + ".com",
		" https://example.com", "https://example.com ", "https://exa\tmple.com", "https://example.com\n",
		"https://example.com\x00", "https://example.com\x7f", "https://example.com\u00a0",
		"https://" + strings.Repeat("a", 2048),
	} {
		t.Run(raw, func(t *testing.T) {
			if got, err := NormalizeHotlinkOrigin(raw); err == nil {
				t.Fatalf("invalid origin accepted as %q", got)
			}
		})
	}
	allowed, _ := NormalizeHotlinkOrigin("https://trusted.example")
	for _, raw := range []string{"https://trusted.example.evil.test", "https://evil-trusted.example", "http://trusted.example", "https://trusted.example:444"} {
		if got, err := NormalizeHotlinkOrigin(raw); err != nil || got == allowed {
			t.Fatalf("distinct origin collapsed into allowlist: %q -> %q (%v)", raw, got, err)
		}
	}
}

func TestValidateHotlinkAndDecode(t *testing.T) {
	valid := Hotlink{Enabled: true, PathGlobs: []string{"/static/*", "/中文/?.jpg"}, AllowedOrigins: []string{"HTTPS://Example.COM:443/"}, AllowEmptyReferer: true}
	for _, h := range []Hotlink{{}, valid, {AllowedOrigins: []string{"https://example.com"}}, {PathGlobs: []string{"/static/*"}}} {
		if err := ValidateHotlink(h); err != nil {
			t.Fatalf("valid hotlink rejected: %+v: %v", h, err)
		}
	}
	invalid := []Hotlink{
		{Enabled: true}, {Enabled: true, PathGlobs: []string{"/static/*"}}, {Enabled: true, AllowedOrigins: []string{"https://example.com"}},
		{PathGlobs: []string{"relative"}}, {PathGlobs: []string{"/**"}}, {PathGlobs: []string{"/bad["}},
		{PathGlobs: make([]string, 65)}, {AllowedOrigins: []string{"https://example.com/path"}},
		{AllowedOrigins: []string{"https://example.com", "HTTPS://EXAMPLE.COM:443/"}},
		{AllowedOrigins: []string{"http://[2001:db8::1]", "http://[2001:0db8::1]:80/"}},
	}
	for _, h := range invalid {
		err := ValidateHotlink(h)
		if err == nil || !strings.Contains(err.Error(), "hotlink.") || strings.Contains(err.Error(), "tamper_glob") {
			t.Fatalf("invalid configuration/error prefix: %+v, %v", h, err)
		}
		c := baseConfig()
		c.Sites[0].Hotlink = h
		b, _ := json.Marshal(c)
		if _, err := Decode(b); err == nil {
			t.Fatalf("whole config accepted invalid hotlink: %+v", h)
		}
	}
	c := baseConfig()
	c.Sites[0].Hotlink = valid
	b, _ := json.Marshal(c)
	got, err := Decode(b)
	if err != nil || !reflect.DeepEqual(got.Sites[0].Hotlink, valid) {
		t.Fatalf("decode lost or rewrote hotlink: %+v (%v)", got, err)
	}
	b = []byte(strings.Replace(string(b), `"enabled":true`, `"enabled":true,"typo":1`, 1))
	if _, err := Decode(b); err == nil || !strings.Contains(err.Error(), "typo") {
		t.Fatalf("unknown nested field accepted: %v", err)
	}
	bounded := Hotlink{Enabled: true}
	for i := 0; i < 64; i++ {
		bounded.PathGlobs = append(bounded.PathGlobs, fmt.Sprintf("/assets/%d/*", i))
		bounded.AllowedOrigins = append(bounded.AllowedOrigins, fmt.Sprintf("https://host%d.example", i))
	}
	if err := ValidateHotlink(bounded); err != nil {
		t.Fatalf("64 entries rejected: %v", err)
	}
	bounded.AllowedOrigins = append(bounded.AllowedOrigins, "https://extra.example")
	for _, enabled := range []bool{true, false} {
		bounded.Enabled = enabled
		if err := ValidateHotlink(bounded); err == nil {
			t.Fatal("65 origins accepted")
		}
	}
}
