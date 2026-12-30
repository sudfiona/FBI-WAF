package admin

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"fbiwaf/internal/config"
)

func TestV1MultiUpstreamCustomHostAndHTTPHTTPSCoexistAPI(t *testing.T) {
	srv, rt := newV1Test(t)
	tok := rt.Config().Admin.APIToken

	// 1) Create a multi-port mixed HTTP + HTTPS site with custom Host and Smooth WRR load balancing
	createBody := `{
		"id": "multi-lb",
		"name": "多端口混合均衡站点",
		"domains": ["lb.example.test"],
		"upstream_host": "origin-custom.internal.test",
		"upstream_host_mode": "custom",
		"load_balance": "weighted_round_robin",
		"force_https": false,
		"mode": "block",
		"upstreams": [
			{"url": "http://10.0.1.10:8080", "weight": 3, "enabled": true},
			{"url": "https://10.0.1.11:8443", "weight": 2, "host": "tls-edge.internal.test", "enabled": true},
			{"url": "http://10.0.1.12:9090", "weight": 1, "backup": true, "enabled": true}
		]
	}`
	w := requestV1(srv, http.MethodPost, "/api/v1/sites", createBody, tok, nil)
	if w.Code != 200 {
		t.Fatalf("POST /api/v1/sites status=%d body=%s", w.Code, w.Body.String())
	}

	// 2) Query GET /api/v1/sites/multi-lb/upstreams
	w = requestV1(srv, http.MethodGet, "/api/v1/sites/multi-lb/upstreams", "", tok, nil)
	if w.Code != 200 {
		t.Fatalf("GET /api/v1/sites/multi-lb/upstreams status=%d body=%s", w.Code, w.Body.String())
	}
	var poolEnv struct {
		Data struct {
			LoadBalance      string `json:"load_balance"`
			UpstreamHost     string `json:"upstream_host"`
			CoexistHTTPHTTPS bool   `json:"coexist_http_https"`
			HTTPCount        int    `json:"http_count"`
			HTTPSCount       int    `json:"https_count"`
			TotalCount       int    `json:"total_count"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &poolEnv); err != nil {
		t.Fatal(err)
	}
	if poolEnv.Data.LoadBalance != "weighted_round_robin" ||
		poolEnv.Data.UpstreamHost != "origin-custom.internal.test" ||
		!poolEnv.Data.CoexistHTTPHTTPS ||
		poolEnv.Data.HTTPCount != 2 ||
		poolEnv.Data.HTTPSCount != 1 ||
		poolEnv.Data.TotalCount != 3 {
		t.Fatalf("unexpected upstream pool response: %+v", poolEnv.Data)
	}

	// 3) Reject invalid load_balance algorithm
	badBody := `{
		"id": "bad-lb",
		"name": "Bad LB",
		"domains": ["bad.example.test"],
		"load_balance": "unknown_algo",
		"upstreams": [{"url": "http://10.0.1.10:8080", "weight": 1}]
	}`
	w = requestV1(srv, http.MethodPost, "/api/v1/sites", badBody, tok, nil)
	if w.Code != 400 {
		t.Fatalf("expected 400 for invalid load_balance, got %d body=%s", w.Code, w.Body.String())
	}

	// 4) Verify multi-port HTTP & HTTPS listener validation (coexistence across multiple ports)
	cfg := config.Default()
	cfg.Sites = []config.Site{{ID: "s1", Name: "s1", Domains: []string{"s1.test"}, Upstream: "http://127.0.0.1:8080"}}
	cfg.Server.HTTPListen = ":80,:8080"
	cfg.Server.HTTPSListen = ":443,:8443"
	cfg.Admin.Listen = "127.0.0.1:9443"
	if err := config.Validate(cfg); err != nil {
		t.Fatalf("expected multi-port HTTP+HTTPS listen addresses valid, got: %v", err)
	}
	cfg.Server.HTTPSListen = ":443,:8080" // conflicts with HTTPListen :8080
	if err := config.Validate(cfg); err == nil {
		t.Fatalf("expected duplicate port conflict between HTTP and HTTPS listeners to fail validation")
	}

	// 5) Audit Regression: PUT /api/v1/sites/{id} MUST preserve sub-resources (Maintenance, SiteAuth, OriginAuthSecret, CMSProfiles)
	curCfg := rt.Config()
	for i := range curCfg.Sites {
		if curCfg.Sites[i].ID == "multi-lb" {
			curCfg.Sites[i].OriginAuthSecret = "secret-origin-hmac-key"
			curCfg.Sites[i].CMSProfiles = []string{"wordpress", "spring"}
			curCfg.Sites[i].Maintenance = &config.MaintenanceConfig{Enabled: true, Mode: "observe", ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)}
		}
	}
	updateBody := `{
		"id": "multi-lb",
		"name": "多端口混合均衡站点-更新",
		"domains": ["lb.example.test"],
		"upstream_host": "origin-v2.internal.test",
		"upstream_host_mode": "custom",
		"load_balance": "least_conn",
		"upstreams": [{"url": "http://10.0.1.10:8080", "weight": 1}]
	}`
	w = requestV1(srv, http.MethodPut, "/api/v1/sites/multi-lb", updateBody, tok, nil)
	if w.Code != 200 {
		t.Fatalf("PUT /api/v1/sites/multi-lb status=%d body=%s", w.Code, w.Body.String())
	}
	var updatedSite config.Site
	for _, st := range rt.Config().Sites {
		if st.ID == "multi-lb" {
			updatedSite = st
		}
	}
	if updatedSite.OriginAuthSecret != "secret-origin-hmac-key" || len(updatedSite.CMSProfiles) != 2 || updatedSite.Maintenance == nil || !updatedSite.Maintenance.Enabled {
		t.Fatalf("PUT /api/v1/sites/{id} lost sub-resource configs: %+v", updatedSite)
	}

	// 6) Audit Regression: PUT /api/v1/semantic/smart/feeds must reject non-HTTPS custom_mirror_base
	w = requestV1(srv, http.MethodPut, "/api/v1/semantic/smart/feeds", `{"mirror_profile":"custom_mirror","custom_mirror_base":"http://insecure-mirror.test"}`, tok, nil)
	if w.Code != 400 {
		t.Fatalf("expected 400 for non-HTTPS custom_mirror_base, got %d body=%s", w.Code, w.Body.String())
	}
}
