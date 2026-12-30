package admin

import (
	"crypto/x509"
	"encoding/json"
	"net/url"
	"testing"
	"time"

	"fbiwaf/internal/config"
	"fbiwaf/internal/fusion"
)

func TestV1ProbeEffectiveSiteMode(t *testing.T) {
	for _, tc := range []struct {
		name      string
		global    config.Mode
		site      config.Mode
		runMode   string
		auditOnly bool
		wantBlock bool
	}{
		{name: "global_monitor_site_block", global: config.ModeMonitor, site: config.ModeBlock, wantBlock: true},
		{name: "global_off_site_block", global: config.ModeOff, site: config.ModeBlock, wantBlock: true},
		{name: "global_block_site_monitor", global: config.ModeBlock, site: config.ModeMonitor},
		{name: "global_block_site_off", global: config.ModeBlock, site: config.ModeOff},
		{name: "inherited_block", global: config.ModeBlock, wantBlock: true},
		{name: "inherited_monitor", global: config.ModeMonitor},
		{name: "inherited_off", global: config.ModeOff},
		{name: "audit_only", global: config.ModeMonitor, site: config.ModeBlock, auditOnly: true},
		{name: "mirror", global: config.ModeMonitor, site: config.ModeBlock, runMode: "mirror"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, rt := newV1Test(t)
			rt.cfg.Mode = tc.global
			rt.cfg.Sites[0].Mode = tc.site
			rt.cfg.Sites[0].RunMode = tc.runMode
			rt.cfg.Rules.AuditOnly = tc.auditOnly
			u, err := url.Parse("spiffe://fbiwaf/site/demo/probe/probe-1")
			if err != nil {
				t.Fatal(err)
			}
			cert := &x509.Certificate{URIs: []*url.URL{u}}
			heartbeat := `{"runtime":"java"}`
			assertEnvelope(t, requestV1(s, "POST", "/api/v1/rasp/heartbeat", heartbeat, "", cert), 200)
			assertEnvelope(t, requestV1(s, "PUT", "/api/v1/rasp/probes", `{"id":"probe-1","mode":"block"}`, rt.cfg.Admin.APIToken, nil), 200)
			w := requestV1(s, "POST", "/api/v1/rasp/heartbeat", heartbeat, "", cert)
			assertEnvelope(t, w, 200)
			var response struct {
				Data fusion.Probe `json:"data"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
				t.Fatal(err)
			}
			if response.Data.BlockEnabled != tc.wantBlock {
				t.Fatalf("heartbeat block_enabled=%v want=%v", response.Data.BlockEnabled, tc.wantBlock)
			}
			event := `{"trace_id":"event-1","client_ip":"192.0.2.88","risk_level":5,"hook_type":"sql","is_mirror_traffic":false}`
			assertEnvelope(t, requestV1(s, "POST", "/api/v1/rasp/events", event, "", cert), 200)
			deadline := time.Now().Add(time.Second)
			for len(rt.center.Alerts()) == 0 && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
			}
			if len(rt.center.Alerts()) != 1 {
				t.Fatal("event was not processed")
			}
			if got := len(rt.center.Bans()) > 0; got != tc.wantBlock {
				t.Fatalf("event automatic ban=%v want=%v", got, tc.wantBlock)
			}
		})
	}
}
