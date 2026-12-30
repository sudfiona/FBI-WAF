package site

import (
	"strings"
	"testing"

	"fbiwaf/internal/config"
	"fbiwaf/internal/rules"
)

func TestClusterConfigurationRequiresRestart(t *testing.T) {
	cfg := &config.Config{}
	r := New(cfg, rules.New(rules.Options{}), nil)
	defer r.Close()
	for _, change := range []struct {
		name string
		edit func(*config.Config)
	}{
		{"listener", func(c *config.Config) { c.Cluster.Enabled = true }},
		{"publisher", func(c *config.Config) { c.Cluster.PublisherEnabled = true }},
		{"allowlist", func(c *config.Config) { c.Cluster.AllowedNodeIDs = []string{"spiffe://fbiwaf/cluster/test/node/a"} }},
		{"endpoint", func(c *config.Config) { c.Cluster.Endpoint = "localhost:9444" }},
		{"trust", func(c *config.Config) { c.Cluster.ClientCAFile = "new-ca.pem" }},
	} {
		t.Run(change.name, func(t *testing.T) {
			next := *cfg
			change.edit(&next)
			if err := r.ReloadChecked(&next); err == nil || !strings.Contains(err.Error(), "cluster configuration is startup-only") {
				t.Fatalf("changed startup transport accepted: %v", err)
			}
			if r.Config() != cfg {
				t.Fatal("rejected configuration was published")
			}
		})
	}
	if err := r.ReloadChecked(cfg); err != nil {
		t.Fatalf("unchanged cluster rejected: %v", err)
	}
}
