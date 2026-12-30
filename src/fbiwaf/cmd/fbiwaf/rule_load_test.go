package main

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"fbiwaf/internal/config"
	"fbiwaf/internal/rules"
	"fbiwaf/internal/site"
	"fbiwaf/internal/tx"
	"fbiwaf/internal/update"
)

const processOldRule = `SecRule REQUEST_URI "@streq /old" "id:process-old,phase:1,deny,status:451,t:none"`
const processNewRule = `SecRule REQUEST_URI "@streq /new" "id:process-new,phase:1,deny,status:429,t:none"`

func TestProcessRuleLoadRejectsWholeCandidate(t *testing.T) {
	for _, kind := range []string{"missing", "directory", "oversize", "syntax", "mixed", "batch"} {
		t.Run(kind, func(t *testing.T) {
			cfg := validConfig(t)
			path := filepath.Join(t.TempDir(), "rules.conf")
			cfg.Rules.Files = []string{path}
			if err := os.WriteFile(path, []byte(processOldRule), 0600); err != nil {
				t.Fatal(err)
			}
			eng := rules.New(rules.Options{})
			if _, err := loadRules(eng, cfg); err != nil {
				t.Fatal(err)
			}
			eng.SetDisabled([]string{"future"})
			before, items := eng.Stats(), eng.Items("", "", 0)
			switch kind {
			case "missing":
				cfg.Rules.Files = append(cfg.Rules.Files, path+".missing")
			case "directory":
				cfg.Rules.Files = append(cfg.Rules.Files, t.TempDir())
			case "oversize":
				if err := os.WriteFile(path, []byte("#"+strings.Repeat("x", 8<<20)), 0600); err != nil {
					t.Fatal(err)
				}
			case "syntax", "mixed":
				body := `SecRule REQUEST_URI "@rx [" "id:bad,phase:1,deny"`
				if kind == "mixed" {
					body = processNewRule + "\n" + body
				}
				if err := os.WriteFile(path, []byte(body), 0600); err != nil {
					t.Fatal(err)
				}
			case "batch":
				for i := 0; i < 5; i++ {
					p := filepath.Join(t.TempDir(), "large.conf")
					if err := os.WriteFile(p, []byte("#"+strings.Repeat("x", 7<<20)), 0600); err != nil {
						t.Fatal(err)
					}
					cfg.Rules.Files = append(cfg.Rules.Files, p)
				}
			}
			if _, err := loadRules(eng, cfg); err == nil {
				t.Fatal("invalid candidate accepted")
			}
			if !reflect.DeepEqual(before, eng.Stats()) || !reflect.DeepEqual(items, eng.Items("", "", 0)) || !reflect.DeepEqual(eng.DisabledIDs(), []string{"future"}) {
				t.Fatal("failed candidate changed engine")
			}
			tr := tx.New()
			if err := tr.Populate(httptest.NewRequest("GET", "http://example.test/old", nil), "s1", "", nil, 1024); err != nil {
				t.Fatal(err)
			}
			eng.Evaluate(tr, 1)
			if tr.RuleID != "process-old" || tr.Status != 451 {
				t.Fatalf("old decision lost: %+v", tr)
			}
			cfg.Rules.Files = []string{path}
			if err := os.WriteFile(path, []byte(processNewRule), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := loadRules(eng, cfg); err != nil {
				t.Fatal(err)
			}
			if got := eng.Items("process-", "", 0); len(got) != 1 || got[0].ID != "process-new" {
				t.Fatalf("recovery: %+v", got)
			}
		})
	}
}

func TestProcessSIGHUPRejectsBeforeRuntimeCommit(t *testing.T) {
	cfg := validConfig(t)
	cfg.Admin = bcryptAdmin(t)
	cfg.Server.HTTPSListen = ""
	path := filepath.Join(t.TempDir(), "rules.conf")
	cfg.Rules.Files = []string{path}
	if err := os.WriteFile(path, []byte(processOldRule), 0600); err != nil {
		t.Fatal(err)
	}
	eng := rules.New(rules.Options{})
	if _, err := loadRules(eng, cfg); err != nil {
		t.Fatal(err)
	}
	rt := site.New(cfg, eng, nil)
	defer rt.Close()
	before := eng.Stats()
	next := *cfg
	next.Rules = cfg.Rules
	next.Rules.InboundThreshold = 29
	next.Sites = append([]config.Site(nil), cfg.Sites...)
	next.Sites[0].Upstream = "http://127.0.0.1:9999"
	configPath := filepath.Join(t.TempDir(), "config.json")
	if err := config.Save(&next, configPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(processNewRule+"\n"+`SecAction "id:bad,phase:9,deny"`), 0600); err != nil {
		t.Fatal(err)
	}
	reload(&configPath, rt, eng, nil)
	if rt.Config() != cfg || !reflect.DeepEqual(before, eng.Stats()) {
		t.Fatal("bad rules committed runtime/config")
	}
	if err := os.WriteFile(path, []byte(processNewRule), 0600); err != nil {
		t.Fatal(err)
	}
	reload(&configPath, rt, eng, nil)
	if rt.Config().Rules.InboundThreshold != 29 || rt.Config().Sites[0].Upstream != next.Sites[0].Upstream {
		t.Fatal("valid reload not committed")
	}
	if got := eng.Items("process-", "", 0); len(got) != 1 || got[0].ID != "process-new" {
		t.Fatalf("recovery rules %+v", got)
	}
}

func TestProcessUpdaterCallbackKeepsOldRulesOnFailure(t *testing.T) {
	cfg := validConfig(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "rules.conf")
	cfg.Rules.Files = []string{path}
	if err := os.WriteFile(path, []byte(processOldRule), 0600); err != nil {
		t.Fatal(err)
	}
	eng := rules.New(rules.Options{})
	if _, err := loadRules(eng, cfg); err != nil {
		t.Fatal(err)
	}
	before := eng.Stats()
	cfg.Subscribe = config.Subscribe{Enabled: true, Dir: filepath.Join(dir, "subscribe"), Sources: []config.SubscribeSource{{Name: "test", URL: "https://example.test/manifest.json", Enabled: true}}}
	u, _ := buildUpdater(cfg, filepath.Join(dir, "config.json"), eng)
	if u == nil {
		t.Fatal("no updater")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := u.Options().OnApplied(update.Result{Version: "test"}); err == nil {
		t.Fatal("callback swallowed load failure")
	}
	if !reflect.DeepEqual(before, eng.Stats()) {
		t.Fatal("callback changed old rules")
	}
	if err := os.WriteFile(path, []byte(processNewRule), 0600); err != nil {
		t.Fatal(err)
	}
	if err := u.Options().OnApplied(update.Result{Version: "test"}); err != nil {
		t.Fatal(err)
	}
}

func TestProcessUpdaterUsesActiveConfig(t *testing.T) {
	cfg := validConfig(t)
	dir := t.TempDir()
	oldPath, newPath := filepath.Join(dir, "old.conf"), filepath.Join(dir, "new.conf")
	cfg.Rules.Files = []string{oldPath}
	cfg.Subscribe = config.Subscribe{Enabled: true, Dir: filepath.Join(dir, "subscribe"), Sources: []config.SubscribeSource{{URL: "https://example.test/manifest.json", Enabled: true}}}
	active := cfg
	eng := rules.New(rules.Options{})
	u, _ := buildUpdater(cfg, filepath.Join(dir, "config.json"), eng, func() *config.Config { return active })
	if u == nil {
		t.Fatal("no updater")
	}
	next := *cfg
	next.Rules.Files = []string{newPath}
	active = &next
	if err := os.WriteFile(newPath, []byte(processNewRule), 0600); err != nil {
		t.Fatal(err)
	}
	if err := u.Options().OnApplied(update.Result{}); err != nil {
		t.Fatal(err)
	}
	if got := eng.Items("process-", "", 0); len(got) != 1 || got[0].ID != "process-new" {
		t.Fatalf("active config ignored: %+v", got)
	}
	before := eng.Stats()
	for _, unavailable := range []*config.Config{cfg, nil} {
		active = unavailable
		if err := u.Options().OnApplied(update.Result{}); err == nil {
			t.Fatal("missing active source accepted")
		}
		if !reflect.DeepEqual(before, eng.Stats()) {
			t.Fatal("unavailable active source changed engine")
		}
	}
}
