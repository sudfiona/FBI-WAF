package admin

import (
	"encoding/json"
	"testing"
)

func TestV1TrafficProtectionAPIs(t *testing.T) {
	s, _, c := newTamperAPITest(t)
	t.Cleanup(s.Close)

	tok := c.Admin.APIToken
	siteID := c.Sites[0].ID

	// 1. Waiting Room: invalid bounds rejected (400), valid config accepted (200), stats & drain gate.
	assertEnvelope(t, requestV1(s, "PUT", "/api/v1/sites/"+siteID+"/waiting-room", `{"enabled":true,"max_active_sessions":2000000}`, tok, nil), 400)
	assertEnvelope(t, requestV1(s, "PUT", "/api/v1/sites/"+siteID+"/waiting-room", `{"enabled":true,"max_active_sessions":20,"active_timeout_sec":60,"max_queue_size":100,"max_wait_sec":300,"per_ip_max_sessions":5,"queue_poll_interval_sec":3}`, tok, nil), 200)

	wGetWR := requestV1(s, "GET", "/api/v1/sites/"+siteID+"/waiting-room", "", tok, nil)
	assertEnvelope(t, wGetWR, 200)
	var wrEnv struct {
		Data struct {
			Config struct {
				Enabled           bool `json:"enabled"`
				MaxActiveSessions int  `json:"max_active_sessions"`
			} `json:"config"`
		} `json:"data"`
	}
	if err := json.Unmarshal(wGetWR.Body.Bytes(), &wrEnv); err != nil {
		t.Fatal(err)
	}
	if !wrEnv.Data.Config.Enabled || wrEnv.Data.Config.MaxActiveSessions != 20 {
		t.Fatalf("unexpected waiting room config: %+v", wrEnv.Data.Config)
	}

	assertEnvelope(t, requestV1(s, "GET", "/api/v1/sites/"+siteID+"/waiting-room/stats", "", tok, nil), 200)
	// Drain requires confirm:true (17C.2.9).
	assertEnvelope(t, requestV1(s, "POST", "/api/v1/sites/"+siteID+"/waiting-room/drain", `{}`, tok, nil), 400)
	assertEnvelope(t, requestV1(s, "POST", "/api/v1/sites/"+siteID+"/waiting-room/drain", `{"confirm":true}`, tok, nil), 200)

	// 2. Site & Global Rate Limit: validation, CRUD, logs, unban.
	assertEnvelope(t, requestV1(s, "PUT", "/api/v1/sites/"+siteID+"/rate-limit", `{"enabled":true,"rules":[{"name":"bad","enabled":true,"dimension":"invalid","window_sec":60,"threshold":10,"action":"ban"}]}`, tok, nil), 400)
	validRL := `{"enabled":true,"ipv6_prefix_len":64,"rules":[{"name":"api-cc","enabled":true,"path_match":"prefix","path_pattern":"/api/","dimension":"ip+path","window_sec":60,"threshold":30,"action":"challenge","action_ttl_sec":120}]}`
	assertEnvelope(t, requestV1(s, "PUT", "/api/v1/sites/"+siteID+"/rate-limit", validRL, tok, nil), 200)
	assertEnvelope(t, requestV1(s, "GET", "/api/v1/sites/"+siteID+"/rate-limit", "", tok, nil), 200)
	assertEnvelope(t, requestV1(s, "GET", "/api/v1/sites/"+siteID+"/rate-limit/logs", "", tok, nil), 200)
	// Unban all requires confirm:true (17C.3.6 safety gate).
	assertEnvelope(t, requestV1(s, "POST", "/api/v1/sites/"+siteID+"/rate-limit/unban", `{"all":true}`, tok, nil), 400)
	assertEnvelope(t, requestV1(s, "POST", "/api/v1/sites/"+siteID+"/rate-limit/unban", `{"all":true,"confirm":true}`, tok, nil), 200)

	assertEnvelope(t, requestV1(s, "PUT", "/api/v1/rate-limit", validRL, tok, nil), 200)
	assertEnvelope(t, requestV1(s, "GET", "/api/v1/rate-limit", "", tok, nil), 200)
	assertEnvelope(t, requestV1(s, "GET", "/api/v1/rate-limit/logs", "", tok, nil), 200)
	assertEnvelope(t, requestV1(s, "POST", "/api/v1/rate-limit/unban", `{"all":true}`, tok, nil), 400)
	assertEnvelope(t, requestV1(s, "POST", "/api/v1/rate-limit/unban", `{"all":true,"confirm":true}`, tok, nil), 200)

	// 3. Replay Protection: validation, CRUD, stats.
	assertEnvelope(t, requestV1(s, "PUT", "/api/v1/sites/"+siteID+"/replay-protection", `{"enabled":true,"compat_mode":"bogus"}`, tok, nil), 400)
	assertEnvelope(t, requestV1(s, "PUT", "/api/v1/sites/"+siteID+"/replay-protection", `{"enabled":true,"methods":["POST","PUT"],"nonce_ttl_sec":300,"grace_window_ms":2000,"compat_mode":"observe","inject_mode":"auto"}`, tok, nil), 200)
	assertEnvelope(t, requestV1(s, "GET", "/api/v1/sites/"+siteID+"/replay-protection", "", tok, nil), 200)
	assertEnvelope(t, requestV1(s, "GET", "/api/v1/sites/"+siteID+"/replay-protection/stats", "", tok, nil), 200)
}
