package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"fbiwaf/internal/config"
	"fbiwaf/internal/rules"
	"fbiwaf/internal/update"
)

// TestBuildUpdaterWiresEverySourceAndInterval pins the wiring #9 adds: every
// enabled source reaches the updater (not just the first one), a disabled
// source is skipped, and the poll period is the smallest enabled interval so a
// source that wants a fresh copy every ten minutes does not wait for the rest.
func TestBuildUpdaterWiresEverySourceAndInterval(t *testing.T) {
	dir := t.TempDir()
	rulesDir := filepath.Join(dir, "rules")
	if err := os.MkdirAll(rulesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := validConfig(t)
	cfg.Rules.Files = []string{filepath.Join(rulesDir, "rules.conf")}
	cfg.Subscribe = config.Subscribe{
		Enabled: true,
		Channel: "stable",
		Dir:     filepath.Join(dir, "subscribe"),
		Sources: []config.SubscribeSource{
			{Name: "主源", URL: "https://primary.example.com/manifest.json", Enabled: true, IntervalSec: 3600},
			{Name: "灾备源", URL: "https://standby.example.com/manifest.json", Enabled: true, IntervalSec: 600},
			{Name: "停用源", URL: "https://off.example.com/manifest.json", Enabled: false, IntervalSec: 60},
		},
	}

	up, every := buildUpdater(cfg, filepath.Join(dir, "config.json"), rules.New(rules.Options{}))
	if up == nil {
		t.Fatal("subscribe.enabled 为真且有启用源，buildUpdater 不应返回 nil")
	}
	if every != 600*time.Second {
		t.Fatalf("轮询间隔 = %s，期望取最小启用间隔 10m0s", every)
	}
	opts := up.Options()
	if len(opts.Sources) != 2 {
		t.Fatalf("更新器拿到 %d 个源，期望 2 个（停用的源应跳过）", len(opts.Sources))
	}
	if opts.Sources[0].Name != "主源" || opts.Sources[1].Name != "灾备源" {
		t.Fatalf("源顺序被改写: %+v", opts.Sources)
	}
	for _, s := range opts.Sources {
		if s.URL == "https://off.example.com/manifest.json" {
			t.Fatal("停用的源被接进了更新器")
		}
	}
}

// TestBuildUpdaterSkipsBrokenKeyOnly: one malformed public key must drop that
// channel and keep the others, instead of disabling the whole updater.
func TestBuildUpdaterSkipsBrokenKeyOnly(t *testing.T) {
	dir := t.TempDir()
	rulesDir := filepath.Join(dir, "rules")
	if err := os.MkdirAll(rulesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := validConfig(t)
	cfg.Rules.Files = []string{filepath.Join(rulesDir, "rules.conf")}
	cfg.Subscribe = config.Subscribe{
		Enabled: true,
		Channel: "stable",
		Dir:     filepath.Join(dir, "subscribe"),
		Sources: []config.SubscribeSource{
			{Name: "坏公钥源", URL: "https://a.example.com/manifest.json", Enabled: true, IntervalSec: 600, PublicKey: "not-base64-!!"},
			{Name: "好源", URL: "https://b.example.com/manifest.json", Enabled: true, IntervalSec: 900},
		},
	}
	up, every := buildUpdater(cfg, filepath.Join(dir, "config.json"), rules.New(rules.Options{}))
	if up == nil {
		t.Fatal("一个源的公钥坏了不该让更新器整个停掉")
	}
	opts := up.Options()
	if len(opts.Sources) != 1 || opts.Sources[0].Name != "好源" {
		t.Fatalf("期望只保留好源，实际 %+v", opts.Sources)
	}
	if every != 900*time.Second {
		t.Fatalf("轮询间隔 = %s，期望 15m0s", every)
	}
}

// TestBuildUpdaterDisabledByConfig: subscribe disabled means no updater and no
// poller, and it is logged rather than silently skipped.
func TestBuildUpdaterDisabledByConfig(t *testing.T) {
	cfg := validConfig(t)
	cfg.Subscribe = config.Subscribe{Enabled: false}
	up, every := buildUpdater(cfg, filepath.Join(t.TempDir(), "config.json"), rules.New(rules.Options{}))
	if up != nil || every != 0 {
		t.Fatalf("关闭订阅时不应构造更新器，得到 up=%v every=%s", up, every)
	}
}

// TestStartPollerNoopPaths: a nil updater or a zero interval must produce a
// poller that is already done, so shutdown never waits on a goroutine that does
// not exist.
func TestStartPollerNoopPaths(t *testing.T) {
	for _, tc := range []struct {
		name  string
		up    *update.Updater
		every time.Duration
	}{
		{"nil updater", nil, time.Second},
		{"zero interval", nil, 0},
	} {
		stop, done := startPoller(tc.up, tc.every)
		stop()
		select {
		case <-done:
		default:
			t.Fatalf("%s: done 应立即关闭", tc.name)
		}
	}
}

// TestStartPollerStopsPromptly: with a real updater the poller must exit on
// stop() and not linger past the shutdown budget.
func TestStartPollerStopsPromptly(t *testing.T) {
	dir := t.TempDir()
	rulesDir := filepath.Join(dir, "rules")
	if err := os.MkdirAll(rulesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := validConfig(t)
	cfg.Rules.Files = []string{filepath.Join(rulesDir, "rules.conf")}
	cfg.Subscribe = config.Subscribe{
		Enabled: true,
		Channel: "stable",
		Dir:     filepath.Join(dir, "subscribe"),
		Sources: []config.SubscribeSource{
			// A closed local port: the first round fails fast, which is exactly
			// the "feed is down" case the poller must survive.
			{Name: "死源", URL: "http://127.0.0.1:9/manifest.json", Enabled: true, IntervalSec: 600},
		},
	}
	up, every := buildUpdater(cfg, filepath.Join(dir, "config.json"), rules.New(rules.Options{}))
	if up == nil {
		t.Fatal("buildUpdater 返回 nil")
	}
	stop, done := startPoller(up, every)
	time.Sleep(100 * time.Millisecond)
	start := time.Now()
	stop()
	select {
	case <-done:
		if took := time.Since(start); took > 5*time.Second {
			t.Fatalf("stop() 用了 %s，超过关停预算", took)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("stop() 之后轮询 goroutine 仍未退出")
	}
}
