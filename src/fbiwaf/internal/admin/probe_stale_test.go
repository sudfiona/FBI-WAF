package admin

import (
	"crypto/x509"
	"encoding/json"
	"net/url"
	"testing"
	"time"

	"fbiwaf/internal/fusion"
)

func TestProbeHeartbeatAndListUseStalePolicyRestriction(t *testing.T) {
	s, rt := newV1Test(t)
	now := time.Unix(1800000000, 0)
	s.now = func() time.Time { return now }
	c := fusion.NewCenter(fusion.Options{Now: func() time.Time { return now }})
	t.Cleanup(c.Close)
	rt.center = c
	p := fusion.DefaultPolicy()
	if err := c.SetRemotePolicy("demo", 17, p); err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("spiffe://fbiwaf/site/demo/probe/stale-probe")
	cert := &x509.Certificate{URIs: []*url.URL{u}}
	heartbeat := func(want bool) {
		t.Helper()
		w := requestV1(s, "POST", "/api/v1/rasp/heartbeat", `{"runtime":"fixture"}`, "", cert)
		assertEnvelope(t, w, 200)
		var response struct {
			Data fusion.Probe `json:"data"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		if response.Data.BlockEnabled != want || !response.Data.Online {
			t.Fatalf("incorrect effective grant: %+v", response.Data)
		}
	}
	heartbeat(false)
	assertEnvelope(t, requestV1(s, "PUT", "/api/v1/rasp/probes/stale-probe", `{"mode":"block"}`, rt.cfg.Admin.APIToken, nil), 200)
	heartbeat(true)
	now = now.Add(10*time.Minute + time.Nanosecond)
	heartbeat(false)
	w := requestV1(s, "GET", "/api/v1/rasp/probes", "", rt.cfg.Admin.APIToken, nil)
	assertEnvelope(t, w, 200)
	var response struct {
		Data struct {
			Probes []fusion.Probe `json:"probes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if len(response.Data.Probes) != 1 || response.Data.Probes[0].BlockEnabled || response.Data.Probes[0].Mode != "block" {
		t.Fatal("probe list lost desired mode or exposed a stale grant")
	}
	event := `{"event_id":"stale-event","trace_id":"stale-trace","hook_type":"exec","risk_level":5,"client_ip":"192.0.2.77"}`
	assertEnvelope(t, requestV1(s, "POST", "/api/v1/rasp/events", event, "", cert), 200)
	if len(c.Bans()) != 0 || len(c.Alerts()) != 1 {
		t.Fatal("stale policy failed to retain observation without a ban")
	}
	if err := c.SetRemotePolicy("demo", 17, p); err != nil {
		t.Fatal(err)
	}
	heartbeat(true)
	event = `{"event_id":"fresh-event","trace_id":"fresh-trace","hook_type":"exec","risk_level":5,"client_ip":"192.0.2.78"}`
	assertEnvelope(t, requestV1(s, "POST", "/api/v1/rasp/events", event, "", cert), 200)
	if len(c.Bans()) != 1 {
		t.Fatal("successful same-revision synchronization did not restore enforcement")
	}
}
