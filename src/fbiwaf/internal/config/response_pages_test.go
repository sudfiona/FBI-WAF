package config

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"fbiwaf/internal/responsepage"
)

func TestResponsePagesConfigRoundTripAndOverridePresence(t *testing.T) {
	global := responsepage.Config{BrandName: `FBI "总部" <&>`, SupportURL: "https://support.example/help?x=1&y=2", BlockHTML: `<main title="中文">{{brand_name}}</main>`}
	custom := responsepage.Config{BlockTitle: "站点拦截", BlockMessage: "请联系管理员 <&>"}
	for _, tc := range []struct {
		name  string
		pages *responsepage.Config
	}{
		{"inherit", nil},
		{"builtin", &responsepage.Config{}},
		{"custom", &custom},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := baseConfig()
			c.ResponsePages, c.Sites[0].ResponsePages = global, tc.pages
			b, err := json.Marshal(c)
			if err != nil {
				t.Fatal(err)
			}
			got, err := Decode(b)
			if err != nil {
				t.Fatal(err)
			}
			if got.ResponsePages != global || !reflect.DeepEqual(got.Sites[0].ResponsePages, tc.pages) {
				t.Fatalf("roundtrip changed global/override: %+v / %+v", got.ResponsePages, got.Sites[0].ResponsePages)
			}
			var document struct {
				Sites []map[string]json.RawMessage `json:"sites"`
			}
			if err := json.Unmarshal(b, &document); err != nil {
				t.Fatal(err)
			}
			_, exists := document.Sites[0]["response_pages"]
			if exists != (tc.pages != nil) {
				t.Fatalf("override presence = %v", exists)
			}
			if tc.pages != nil && *tc.pages == (responsepage.Config{}) && string(document.Sites[0]["response_pages"]) != "{}" {
				t.Fatalf("empty override was not preserved as {}: %s", document.Sites[0]["response_pages"])
			}
		})
	}
	for _, raw := range []string{"", `,"response_pages":null`} {
		got, err := Decode([]byte(`{"sites":[{"name":"demo","upstream":"http://127.0.0.1:1"` + raw + `}]}`))
		if err != nil || got.Sites[0].ResponsePages != nil {
			t.Fatalf("legacy/null inheritance: %+v, %v", got, err)
		}
	}
}

func TestResponsePagesValidationAndFailedSavePreserveConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	valid := baseConfig()
	valid.ResponsePages.BrandName = "Previous global"
	if err := Save(valid, path); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, pages := range []responsepage.Config{
		{AccentColor: "red; background:url(https://evil.test)"},
		{SupportURL: "javascript:alert(1)"},
		{BlockHTML: strings.Repeat("x", (64<<10)+1)},
		{ErrorHTML: "{{"},
		{ChallengeHTML: "{{"},
	} {
		for _, siteOverride := range []bool{false, true} {
			c := baseConfig()
			prefix := "response_pages:"
			if siteOverride {
				c.Sites[0].ResponsePages = &pages
				prefix = "sites[0].response_pages:"
			} else {
				c.ResponsePages = pages
			}
			b, _ := json.Marshal(c)
			if _, err := Decode(b); err == nil || !strings.Contains(err.Error(), prefix) {
				t.Fatalf("invalid pages accepted/missing scope: %v", err)
			}
			if err := Save(c, path); err == nil {
				t.Fatal("invalid pages saved")
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatalf("failed save changed disk: %v", err)
			}
		}
	}
	for _, raw := range []string{`{"unexpected":"x"}`, `{"brand_name":true}`} {
		if _, err := Decode([]byte(`{"sites":[{"name":"demo","upstream":"http://127.0.0.1:1","response_pages":` + raw + `}]}`)); err == nil {
			t.Fatalf("invalid nested shape accepted: %s", raw)
		}
	}
}
