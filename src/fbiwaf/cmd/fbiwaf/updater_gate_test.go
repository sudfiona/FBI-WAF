package main

import (
	"path/filepath"
	"testing"

	"fbiwaf/internal/config"
	"fbiwaf/internal/rules"
)

func TestBuildUpdaterWiresAutoApplyPolicy(t *testing.T) {
	for _, autoApply := range []bool{false, true} {
		t.Run(map[bool]string{false: "stage-only", true: "auto-apply"}[autoApply], func(t *testing.T) {
			dir := t.TempDir()
			cfg := validConfig(t)
			cfg.Rules.Files = []string{filepath.Join(dir, "rules", "rules.conf")}
			cfg.Subscribe = config.Subscribe{
				Enabled: true, AutoApply: autoApply, Dir: filepath.Join(dir, "subscribe"),
				Sources: []config.SubscribeSource{{Name: "local", URL: filepath.Join(dir, "feed", "manifest.json"), Enabled: true, IntervalSec: 60}},
			}
			up, every := buildUpdater(cfg, filepath.Join(dir, "config.json"), rules.New(rules.Options{}))
			if up == nil || every <= 0 {
				t.Fatalf("updater/poller not wired: up=%v every=%s", up, every)
			}
			if got := up.Options().AutoApply; got != autoApply {
				t.Fatalf("AutoApply=%v want=%v", got, autoApply)
			}
		})
	}
}
