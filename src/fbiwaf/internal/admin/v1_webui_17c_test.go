package admin

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWebUI17CContract(t *testing.T) {
	webuiDir := filepath.Join("..", "..", "webui")

	indexBytes, err := os.ReadFile(filepath.Join(webuiDir, "index.html"))
	if err != nil {
		t.Fatalf("read webui/index.html: %v", err)
	}
	indexHTML := string(indexBytes)
	pIdx := strings.Index(indexHTML, `./pages.js`)
	tpIdx := strings.Index(indexHTML, `./traffic_protection.js`)
	aIdx := strings.Index(indexHTML, `./app.js`)
	if pIdx < 0 || tpIdx < 0 || aIdx < 0 || !(pIdx < tpIdx && tpIdx < aIdx) {
		t.Fatalf("index.html must load traffic_protection.js between pages.js and app.js")
	}

	appBytes, err := os.ReadFile(filepath.Join(webuiDir, "app.js"))
	if err != nil {
		t.Fatalf("read webui/app.js: %v", err)
	}
	appJS := string(appBytes)
	for _, route := range []string{`'#/waiting'`, `'#/limit'`, `'#/replay'`} {
		if !strings.Contains(appJS, route) {
			t.Fatalf("app.js missing route %s", route)
		}
	}

	tpBytes, err := os.ReadFile(filepath.Join(webuiDir, "traffic_protection.js"))
	if err != nil {
		t.Fatalf("read webui/traffic_protection.js: %v", err)
	}
	tpJS := string(tpBytes)
	for _, required := range []string{
		`P.waiting`,
		`P.limit`,
		`P.replay`,
		`/api/v1/sites`,
		`/waiting-room`,
		`/waiting-room/stats`,
		`/waiting-room/drain`,
		`/api/v1/rate-limit`,
		`/rate-limit`,
		`/logs`,
		`/unban`,
		`/replay-protection`,
		`/replay-protection/stats`,
		`confirm: true`,
	} {
		if !strings.Contains(tpJS, required) {
			t.Fatalf("traffic_protection.js missing required contract token %q", required)
		}
	}
	if strings.Contains(tpJS, "http://") || strings.Contains(tpJS, "https://") {
		t.Fatalf("traffic_protection.js must not hardcode external http(s) URLs")
	}
}
