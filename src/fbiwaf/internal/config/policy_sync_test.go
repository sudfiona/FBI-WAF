package config

import "testing"

func TestValidatePolicySync(t *testing.T) {
	p := PolicySync{Enabled: true, Endpoint: "127.0.0.1:50051", SiteID: "site-a", NodeID: "edge-a", ClientCertFile: "client.crt", ClientKeyFile: "client.key", CAFile: "ca.crt", ServerName: "controller.local"}
	sites := []Site{{ID: "site-a"}}
	if err := ValidatePolicySync(p, sites); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*PolicySync){"endpoint": func(p *PolicySync) { p.Endpoint = "https://controller:443" }, "site": func(p *PolicySync) { p.SiteID = "other" }, "node": func(p *PolicySync) { p.NodeID = "" }, "CA": func(p *PolicySync) { p.CAFile = "" }, "name": func(p *PolicySync) { p.ServerName = "" }} {
		t.Run(name, func(t *testing.T) {
			bad := p
			change(&bad)
			if ValidatePolicySync(bad, sites) == nil {
				t.Fatal("invalid configuration accepted")
			}
		})
	}
	if err := ValidatePolicySync(PolicySync{}, nil); err != nil {
		t.Fatal("disabled subscription changed legacy validation")
	}
}
