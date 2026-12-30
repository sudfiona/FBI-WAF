package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAIProviderModelsTestAndTasks(t *testing.T) {
	// Mock OpenAI-compatible inference server on localhost
	mockAI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sk-test-secret-1234567890" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/v1/models" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":[{"id":"gpt-4o-mini","owned_by":"openai"},{"id":"o3-mini","owned_by":"openai"}]}`))
			return
		}
		if r.URL.Path == "/v1/chat/completions" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"OK - defensive advisory report"}}]}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer mockAI.Close()

	s, rt := newTestAdminServer(t)
	h := s.Handler()

	// 1) Private endpoint MUST be rejected when allow_private_endpoint=false
	putBad := `{"enabled":true,"base_url":"` + mockAI.URL + `/v1","api_key":"sk-test-secret-1234567890","allow_private_endpoint":false}`
	req1 := httptest.NewRequest("PUT", "/api/v1/ai/provider", strings.NewReader(putBad))
	req1.Header.Set("Content-Type", "application/json")
	req1.SetBasicAuth(rt.cfg.Admin.User, "test-admin-password-123")
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for private endpoint when disallowed, got %d", rec1.Code)
	}

	// 2) Save provider with allow_private_endpoint=true & verify API key is NOT echoed back
	putOK := `{"enabled":true,"base_url":"` + mockAI.URL + `/v1","api_key":"sk-test-secret-1234567890","default_model":"gpt-4o-mini","allow_private_endpoint":true}`
	req2 := httptest.NewRequest("PUT", "/api/v1/ai/provider", strings.NewReader(putOK))
	req2.Header.Set("Content-Type", "application/json")
	req2.SetBasicAuth(rt.cfg.Admin.User, "test-admin-password-123")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("PUT ai/provider failed: %d %s", rec2.Code, rec2.Body.String())
	}
	if strings.Contains(rec2.Body.String(), "sk-test-secret") {
		t.Fatalf("SECURITY: API key leaked in response!")
	}

	// 3) GET /api/v1/ai/models fetches authorized models
	req3 := httptest.NewRequest("GET", "/api/v1/ai/models", nil)
	req3.SetBasicAuth(rt.cfg.Admin.User, "test-admin-password-123")
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusOK || !strings.Contains(rec3.Body.String(), "gpt-4o-mini") {
		t.Fatalf("GET ai/models failed: %d %s", rec3.Code, rec3.Body.String())
	}

	// 4) POST /api/v1/ai/provider/test executes minimal inference ping
	req4 := httptest.NewRequest("POST", "/api/v1/ai/provider/test", strings.NewReader(`{"model_id":"gpt-4o-mini"}`))
	req4.Header.Set("Content-Type", "application/json")
	req4.SetBasicAuth(rt.cfg.Admin.User, "test-admin-password-123")
	rec4 := httptest.NewRecorder()
	h.ServeHTTP(rec4, req4)
	if rec4.Code != http.StatusOK {
		t.Fatalf("POST ai/provider/test failed: %d %s", rec4.Code, rec4.Body.String())
	}

	// 5) POST /api/v1/ai/tasks runs defensive task -> WAITING_APPROVAL -> approve
	req5 := httptest.NewRequest("POST", "/api/v1/ai/tasks", strings.NewReader(`{"task_type":"alert_fp_analysis","context":"检查近期 SQLi 告警"}`))
	req5.Header.Set("Content-Type", "application/json")
	req5.SetBasicAuth(rt.cfg.Admin.User, "test-admin-password-123")
	rec5 := httptest.NewRecorder()
	h.ServeHTTP(rec5, req5)
	if rec5.Code != http.StatusOK {
		t.Fatalf("POST ai/tasks failed: %d %s", rec5.Code, rec5.Body.String())
	}
	var tr struct {
		Data AITaskRecord `json:"data"`
	}
	_ = json.Unmarshal(rec5.Body.Bytes(), &tr)
	if tr.Data.Status != "WAITING_APPROVAL" {
		t.Fatalf("expected WAITING_APPROVAL, got %s", tr.Data.Status)
	}
}
