package config

import (
	"errors"
	"fbiwaf/internal/fusion"
)

// PlanDefault is the conservative, explicit migration template. Legacy Default
// intentionally retains its old profile for existing installations.
func PlanDefault() *Config {
	c := Default()
	c.Mode = ModeMonitor
	c.Rules.BodyLimit = 16 << 20
	// The daemon always loads the embedded default rules; no missing external file.
	c.Rules.Files = []string{}
	c.Audit.RetainDays = 180
	c.Server.HTTPListen = "127.0.0.1:8080"
	c.Server.HTTPSListen = ""
	c.Evidence = Evidence{Path: "data/evidence/decisions.jsonl", MaxIndexEntries: 4096, MaxRecordBytes: 65536, MaxFileBytes: 256 << 20, FailureMode: "limit"}
	p := fusion.PlanPolicy()
	c.Sites = []Site{{ID: "demo", Name: "FBI-WAF demo", Domains: []string{"demo.local"}, Upstream: "http://127.0.0.1:9000", Mode: ModeMonitor, Fusion: &p, RunMode: "reverse_proxy", CC: c.CC}}
	return c
}

func WritePlanDefault(path string) error {
	if path == "" {
		return errors.New("config path unset")
	}
	return writeFile(PlanDefault(), path)
}
