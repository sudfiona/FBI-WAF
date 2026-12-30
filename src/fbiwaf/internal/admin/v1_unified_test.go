package admin

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"fbiwaf/internal/config"
)

func TestV1UnifiedEndpoints(t *testing.T) {
	srv, rt := newV1Test(t)
	pass := "testing-password-2026"
	_ = rt
	h := srv.Handler()

	call := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.SetBasicAuth("admin", pass)
		req.Header.Set("X-Requested-With", "XMLHttpRequest")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}

	// 1. PolicyIR snapshot endpoint
	if w := call(http.MethodGet, "/api/v1/policy-snapshot", nil); w.Code != 200 {
		t.Fatalf("policy-snapshot GET failed: %d %s", w.Code, w.Body.String())
	}
	if w := call(http.MethodPost, "/api/v1/policy-snapshot/compile", nil); w.Code != 200 {
		t.Fatalf("policy-snapshot compile failed: %d %s", w.Code, w.Body.String())
	}

	// 2. Aggregated SafeLine Attack Events & BT-WAF Reports / Posture
	if w := call(http.MethodGet, "/api/v1/events/aggregated", nil); w.Code != 200 {
		t.Fatalf("events/aggregated failed: %d %s", w.Code, w.Body.String())
	}
	if w := call(http.MethodGet, "/api/v1/analytics/reports", nil); w.Code != 200 {
		t.Fatalf("analytics/reports failed: %d %s", w.Code, w.Body.String())
	}

	// 3. CMS 26+ Profiles GET + PUT toggle
	if w := call(http.MethodGet, "/api/v1/cms-profiles", nil); w.Code != 200 || !bytes.Contains(w.Body.Bytes(), []byte("wordpress")) {
		t.Fatalf("cms-profiles GET failed: %d %s", w.Code, w.Body.String())
	}
	if w := call(http.MethodPut, "/api/v1/cms-profiles", map[string]any{"id": "wordpress", "enabled": false}); w.Code != 200 {
		t.Fatalf("cms-profiles PUT failed: %d %s", w.Code, w.Body.String())
	}

	// 4. GeoIP/IDC policy + lookup
	if w := call(http.MethodPut, "/api/v1/geoip", map[string]any{"enabled": true, "action": "block", "block_idc": true, "country_block": []string{"US"}}); w.Code != 200 {
		t.Fatalf("geoip PUT failed: %d %s", w.Code, w.Body.String())
	}
	if w := call(http.MethodGet, "/api/v1/geoip?lookup=47.74.10.2", nil); w.Code != 200 || !bytes.Contains(w.Body.Bytes(), []byte(`"is_idc":true`)) {
		t.Fatalf("geoip lookup failed: %d %s", w.Code, w.Body.String())
	}

	// 5. Fake-Spider rDNS policy
	if w := call(http.MethodPut, "/api/v1/bot-policy", map[string]any{"enabled": true, "action": "challenge", "cache_ttl_sec": 1800, "lookup_timeout_ms": 250}); w.Code != 200 {
		t.Fatalf("bot-policy PUT failed: %d %s", w.Code, w.Body.String())
	}

	// 6. Approvals workflow: submit -> list -> approve -> rollback
	wSub := call(http.MethodPost, "/api/v1/approvals", map[string]any{
		"type":   "site_change",
		"title":  "测试变更审批",
		"reason": "单测闭环",
		"before": map[string]any{"mode": "block"},
		"after":  map[string]any{"mode": "monitor"},
	})
	if wSub.Code != 200 {
		t.Fatalf("approvals submit failed: %d %s", wSub.Code, wSub.Body.String())
	}
	var subResp struct {
		Data struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(wSub.Body.Bytes(), &subResp); err != nil || subResp.Data.ID == "" {
		t.Fatalf("failed decoding approval id: %s", wSub.Body.String())
	}
	if w := call(http.MethodPost, "/api/v1/approvals/"+subResp.Data.ID+"/approve", map[string]any{"message": "同意"}); w.Code != 200 {
		t.Fatalf("approvals approve failed: %d %s", w.Code, w.Body.String())
	}
	if w := call(http.MethodPost, "/api/v1/approvals/"+subResp.Data.ID+"/rollback", map[string]any{"message": "回滚"}); w.Code != 200 {
		t.Fatalf("approvals rollback failed: %d %s", w.Code, w.Body.String())
	}

	// 7. OWASP CRS 4.x catalog & policy update
	if w := call(http.MethodGet, "/api/v1/crs4/catalog", nil); w.Code != 200 || !bytes.Contains(w.Body.Bytes(), []byte("REQUEST-942-APPLICATION-ATTACK-SQLI.conf")) {
		t.Fatalf("crs4 catalog GET failed: %d %s", w.Code, w.Body.String())
	}
	if w := call(http.MethodPut, "/api/v1/crs4/policy", map[string]any{
		"paranoia_level":     2,
		"inbound_threshold":  6,
		"outbound_threshold": 5,
		"enforcement_mode":   "strict_crs_anomaly",
		"toggles":            map[string]bool{"943": false},
	}); w.Code != 200 {
		t.Fatalf("crs4 policy PUT failed: %d %s", w.Code, w.Body.String())
	}

	// 8. Lexical AST Inspector workbench
	if w := call(http.MethodPost, "/api/v1/semantic/inspect", map[string]any{"sample": "1 /*!50000UNION*/ /*!50000SELECT*/ 1,2"}); w.Code != 200 || !bytes.Contains(w.Body.Bytes(), []byte(`"has_obfuscation":true`)) {
		t.Fatalf("semantic inspect failed: %d %s", w.Code, w.Body.String())
	}

	// 9. Phase 4 Baseline & Self-Learning Whitelist + RASP Correlation
	if w := call(http.MethodGet, "/api/v1/baseline", nil); w.Code != 200 {
		t.Fatalf("baseline GET failed: %d %s", w.Code, w.Body.String())
	}
	wRec := call(http.MethodPost, "/api/v1/baseline/recommendations", map[string]any{
		"site_id": "demo", "route": "/api/note", "param": "memo", "rule_id": "942100", "reason": "富文本误报", "ttl_sec": 3600,
	})
	if wRec.Code != 200 {
		t.Fatalf("baseline recommendation POST failed: %d %s", wRec.Code, wRec.Body.String())
	}
	var recResp struct {
		Data struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	_ = json.Unmarshal(wRec.Body.Bytes(), &recResp)
	if w := call(http.MethodPost, "/api/v1/baseline/recommendations/"+recResp.Data.ID+"/approve", nil); w.Code != 200 {
		t.Fatalf("baseline recommendation approve failed: %d %s", w.Code, w.Body.String())
	}

	// 10. Phase 5 Configurable PII DLP & Origin Cloaking / Cluster Ban Broadcast
	if w := call(http.MethodPut, "/api/v1/dlp/policy", map[string]any{
		"enabled": true, "mask_phone_cn": true, "mask_idcard_cn": true, "strict_checksum": true, "mask_bank_card": true, "mask_cloud_key": true, "mask_private_key": true,
	}); w.Code != 200 {
		t.Fatalf("dlp policy PUT failed: %d %s", w.Code, w.Body.String())
	}
	if w := call(http.MethodPost, "/api/v1/dlp/test", map[string]any{"sample": "tel=13812345678 ak=AKIAIOSFODNN7EXAMPLE"}); w.Code != 200 || bytes.Contains(w.Body.Bytes(), []byte("13812345678")) {
		t.Fatalf("dlp test failed: %d %s", w.Code, w.Body.String())
	}
	if w := call(http.MethodGet, "/api/v1/cluster/origin-check", nil); w.Code != 200 {
		t.Fatalf("cluster origin-check failed: %d %s", w.Code, w.Body.String())
	}
	if w := call(http.MethodPost, "/api/v1/cluster/ban-broadcast", map[string]any{"ip": "203.0.113.88", "seconds": 600, "reason": "test"}); w.Code != 200 {
		t.Fatalf("cluster ban-broadcast failed: %d %s", w.Code, w.Body.String())
	}
	_ = config.ModeBlock
}
