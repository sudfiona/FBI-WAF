package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
	"fbiwaf/internal/rules"
	"fbiwaf/internal/site"
)

func TestV1CustomRulesCRUDReorderSandboxPenaltyAndGatewayE2E(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("upstream-ok"))
	}))
	defer upstream.Close()

	t.Setenv("FBIWAF_DATA_DIR", t.TempDir())
	aud, err := audit.New(t.TempDir(), 1, 200, false)
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	t.Cleanup(func() { _ = aud.Close() })

	c := config.Default()
	c.Mode = config.ModeBlock
	c.Admin.APIToken = strings.Repeat("custom-rules-token-", 3)
	c.Admin.AllowPlain = true
	c.Sites = []config.Site{
		{ID: "site-1", Name: "Demo", Upstream: upstream.URL, Domains: []string{"demo.test"}, Mode: config.ModeBlock},
	}
	rt := site.New(c, rules.New(rules.Options{}), aud)
	t.Cleanup(rt.Fusion().Close)
	s := New(rt, c, filepath.Join(t.TempDir(), "config.json"))
	t.Cleanup(s.Close)

	tok := c.Admin.APIToken

	// 1. PUT site custom rules: whitelist + redirect + penalty rule.
	putBody := `{
		"rules": [
			{
				"id": "r-white",
				"name": "Allow Health",
				"enabled": true,
				"type": "whitelist",
				"order": 1,
				"condition_groups": [{"conditions": [{"field": "path", "op": "eq", "value": "/healthz"}]}]
			},
			{
				"id": "r-redir",
				"name": "Redirect Old",
				"enabled": true,
				"type": "redirect",
				"order": 2,
				"redirect_url": "/new-home",
				"condition_groups": [{"conditions": [{"field": "path", "op": "eq", "value": "/old"}]}]
			},
			{
				"id": "r-pen",
				"name": "Penalty Scanner",
				"enabled": true,
				"type": "penalty",
				"order": 3,
				"penalty_ttl_sec": 300,
				"condition_groups": [
					{"conditions": [
						{"field": "path", "op": "prefix", "value": "/secret"},
						{"field": "header", "key": "X-Scanner", "op": "exists"}
					]},
					{"conditions": [
						{"field": "query", "key": "exploit", "op": "eq", "value": "1"}
					]}
				]
			}
		]
	}`
	w := requestV1(s, "PUT", "/api/v1/sites/site-1/custom-rules", putBody, tok, nil)
	if w.Code != 200 {
		t.Fatalf("PUT site custom-rules expected 200, got %d: %s", w.Code, w.Body.String())
	}

	// 2. Sandbox test (must match r-pen via Group 1 OR condition without adding live penalty).
	sbBody := `{"site_id":"site-1","method":"GET","host":"demo.test","path":"/any","query":"exploit=1","client_ip":"198.51.100.77"}`
	wSB := requestV1(s, "POST", "/api/v1/custom-rules/test", sbBody, tok, nil)
	if wSB.Code != 200 {
		t.Fatalf("POST sandbox test expected 200, got %d: %s", wSB.Code, wSB.Body.String())
	}
	if !strings.Contains(wSB.Body.String(), `"rule_id":"r-pen"`) {
		t.Fatalf("expected sandbox match r-pen, got %s", wSB.Body.String())
	}
	// Verify sandbox did NOT create a live penalty.
	wPen0 := requestV1(s, "GET", "/api/v1/custom-rules/penalties?site_id=site-1", "", tok, nil)
	if !strings.Contains(wPen0.Body.String(), `"total":0`) {
		t.Fatalf("sandbox mutated penalty table: %s", wPen0.Body.String())
	}

	// 3. Gateway E2E: redirect -> 302 /new-home.
	reqRedir := httptest.NewRequest(http.MethodGet, "http://demo.test/old", nil)
	reqRedir.RemoteAddr = "198.51.100.11:1000"
	recRedir := httptest.NewRecorder()
	rt.ServeHTTP(recRedir, reqRedir)
	if recRedir.Code != http.StatusFound || recRedir.Header().Get("Location") != "/new-home" {
		t.Fatalf("expected 302 -> /new-home, got %d loc=%q", recRedir.Code, recRedir.Header().Get("Location"))
	}

	// 4. Gateway E2E: trigger penalty rule -> 403, then subsequent normal request from same IP is ALSO blocked by penalty list!
	reqScan := httptest.NewRequest(http.MethodGet, "http://demo.test/secret/x", nil)
	reqScan.RemoteAddr = "198.51.100.88:1000"
	reqScan.Header.Set("X-Scanner", "sqlmap")
	recScan := httptest.NewRecorder()
	rt.ServeHTTP(recScan, reqScan)
	if recScan.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on penalty rule hit, got %d", recScan.Code)
	}

	reqFollow := httptest.NewRequest(http.MethodGet, "http://demo.test/normal", nil)
	reqFollow.RemoteAddr = "198.51.100.88:1001"
	recFollow := httptest.NewRecorder()
	rt.ServeHTTP(recFollow, reqFollow)
	if recFollow.Code != http.StatusForbidden {
		t.Fatalf("expected 403 from active penalty table, got %d", recFollow.Code)
	}

	// Whitelist rule (/healthz) still passes even while penalized (17C.8.3 priority).
	reqWhite := httptest.NewRequest(http.MethodGet, "http://demo.test/healthz", nil)
	reqWhite.RemoteAddr = "198.51.100.88:1002"
	recWhite := httptest.NewRecorder()
	rt.ServeHTTP(recWhite, reqWhite)
	if recWhite.Code != http.StatusOK {
		t.Fatalf("expected 200 on whitelist /healthz, got %d", recWhite.Code)
	}

	// 5. Verify Prometheus /metrics exports 17C.8 custom rule metrics & active penalties.
	recProm := httptest.NewRecorder()
	reqProm := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	reqProm.RemoteAddr = "127.0.0.1:10005"
	reqProm.Header.Set("Authorization", "Bearer "+tok)
	s.Handler().ServeHTTP(recProm, reqProm)
	if recProm.Code != http.StatusOK {
		t.Fatalf("GET /metrics expected 200, got %d", recProm.Code)
	}
	promBody := recProm.Body.String()
	for _, want := range []string{
		`fbiwaf_custom_rules_total{scope="site",site="site-1"} 3`,
		`fbiwaf_custom_rules_hits_total{scope="site",site="site-1",action="penalty"} 1`,
		`fbiwaf_custom_rules_hits_total{scope="site",site="site-1",action="redirect"} 1`,
		`fbiwaf_custom_rules_active_penalties 1`,
	} {
		if !strings.Contains(promBody, want) {
			t.Fatalf("expected /metrics to contain %q\n%s", want, promBody)
		}
	}

	// 6. Unban penalized IP via API -> subsequent normal request returns 200.
	wUnban := requestV1(s, "POST", "/api/v1/custom-rules/penalties/unban", `{"site_id":"site-1","ip":"198.51.100.88"}`, tok, nil)
	if wUnban.Code != 200 || !strings.Contains(wUnban.Body.String(), `"removed":1`) {
		t.Fatalf("unban expected removed=1, got %d: %s", wUnban.Code, wUnban.Body.String())
	}
	reqAfter := httptest.NewRequest(http.MethodGet, "http://demo.test/normal", nil)
	reqAfter.RemoteAddr = "198.51.100.88:1003"
	recAfter := httptest.NewRecorder()
	rt.ServeHTTP(recAfter, reqAfter)
	if recAfter.Code != http.StatusOK {
		t.Fatalf("expected 200 after penalty unban, got %d", recAfter.Code)
	}

	// 7. Reorder rules via POST /reorder.
	wRe := requestV1(s, "POST", "/api/v1/sites/site-1/custom-rules/reorder", `{"order":["r-pen","r-redir","r-white"]}`, tok, nil)
	if wRe.Code != 200 {
		t.Fatalf("reorder expected 200, got %d: %s", wRe.Code, wRe.Body.String())
	}
	var reResp struct {
		Data struct {
			Rules []config.CustomRule `json:"rules"`
		} `json:"data"`
	}
	if err := json.Unmarshal(wRe.Body.Bytes(), &reResp); err != nil {
		t.Fatalf("decode reorder: %v", err)
	}
	for _, r := range reResp.Data.Rules {
		if r.ID == "r-pen" && r.Order != 1 {
			t.Fatalf("expected r-pen order=1 after reorder, got %d", r.Order)
		}
	}
}

func TestWebUI17C8CustomRulesContract(t *testing.T) {
	webuiDir := filepath.Join("..", "..", "webui")

	idxBytes, err := os.ReadFile(filepath.Join(webuiDir, "index.html"))
	if err != nil {
		t.Fatalf("read index.html: %v", err)
	}
	idx := string(idxBytes)
	crIdx := strings.Index(idx, `./custom_rules.js`)
	appIdx := strings.Index(idx, `./app.js`)
	if crIdx < 0 || appIdx < 0 || crIdx > appIdx {
		t.Fatalf("index.html must load custom_rules.js before app.js")
	}

	appBytes, err := os.ReadFile(filepath.Join(webuiDir, "app.js"))
	if err != nil {
		t.Fatalf("read app.js: %v", err)
	}
	if !strings.Contains(string(appBytes), `'#/custom-rules'`) {
		t.Fatalf("app.js missing '#/custom-rules' route")
	}

	crBytes, err := os.ReadFile(filepath.Join(webuiDir, "custom_rules.js"))
	if err != nil {
		t.Fatalf("read custom_rules.js: %v", err)
	}
	crJS := string(crBytes)
	for _, tok := range []string{
		`P['custom-rules']`,
		`/api/v1/custom-rules`,
		`/api/v1/custom-rules/test`,
		`/api/v1/custom-rules/penalties`,
		`/api/v1/custom-rules/penalties/unban`,
		`/reorder`,
		`confirm: true`,
	} {
		if !strings.Contains(crJS, tok) {
			t.Fatalf("custom_rules.js missing required contract token %q", tok)
		}
	}
	if strings.Contains(crJS, "http://") || strings.Contains(crJS, "https://") {
		t.Fatalf("custom_rules.js must not hardcode external http(s) URLs")
	}
}
