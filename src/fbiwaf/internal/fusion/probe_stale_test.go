package fusion

import (
	"testing"
	"time"
)

func TestRemotePolicyStalenessRevokesProbeBlockGrant(t *testing.T) {
	for _, global := range []bool{false, true} {
		name := "site"
		if global {
			name = "global-fallback"
		}
		t.Run(name, func(t *testing.T) {
			now := time.Unix(1800000000, 0)
			c := NewCenter(Options{Now: func() time.Time { return now }})
			defer c.Close()
			siteID, remoteID := "s-1", "s-1"
			if global {
				remoteID = ""
			}
			p := DefaultPolicy()
			p.ObserveOnly = false
			if err := c.SetRemotePolicy(remoteID, 9, p); err != nil {
				t.Fatal(err)
			}
			beat := func() {
				t.Helper()
				if err := c.Heartbeat(Probe{ID: "p1", SiteID: siteID, Runtime: "fixture"}); err != nil {
					t.Fatal(err)
				}
			}
			beat()
			if err := c.SetProbeMode("p1", "block"); err != nil {
				t.Fatal(err)
			}
			now = now.Add(10 * time.Minute)
			beat()
			if !c.ProbeCanBlock("p1") {
				t.Fatal("grant expired before the specified >10 minute boundary")
			}
			now = now.Add(time.Nanosecond)
			beat() // Probe is online; only its policy is stale.
			if !c.Policy(siteID).ObserveOnly || c.ProbeCanBlock("p1") {
				t.Fatal("fresh heartbeat bypassed stale-policy observation mode")
			}
			if err := c.SetProbeMode("p1", "block"); err != nil {
				t.Fatal(err)
			}
			if c.probes["p1"].BlockEnabled || c.ProbeCanBlock("p1") {
				t.Fatal("operator setting bypassed stale-policy observation mode")
			}
			if mode, online := c.ProbeMode("p1"); mode != "block" || !online {
				t.Fatal("staleness overwrote desired mode or probe liveness")
			}
			if err := c.SetRemotePolicy(remoteID, 9, p); err != nil {
				t.Fatal(err)
			}
			if !c.ProbeCanBlock("p1") {
				t.Fatal("same-revision successful synchronization did not restore eligibility")
			}
		})
	}
}
