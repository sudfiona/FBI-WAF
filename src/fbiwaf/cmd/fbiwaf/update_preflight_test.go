package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"fbiwaf/internal/config"
	"fbiwaf/internal/rules"
	"fbiwaf/internal/ruleset"
	"fbiwaf/internal/subscribe"
	"fbiwaf/internal/tx"
	"fbiwaf/internal/update"
)

func hostCandidate(name, body string) update.CandidateFile {
	return update.CandidateFile{ID: name, Name: name, Kind: subscribe.KindRules, Data: []byte(body)}
}

func hostWrite(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
}

func hostRead(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func hostFeed(t *testing.T, dir, version string, files ...update.CandidateFile) string {
	t.Helper()
	m := subscribe.Manifest{Version: version, GeneratedAt: time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC), Channel: "stable"}
	for _, file := range files {
		hostWrite(t, filepath.Join(dir, file.Name), string(file.Data))
		sum := sha256.Sum256(file.Data)
		m.Items = append(m.Items, subscribe.Item{ID: file.ID, Kind: file.Kind, URL: file.Name, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(file.Data))})
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "manifest.json")
	hostWrite(t, path, string(b))
	return path
}

func hostUpdater(t *testing.T, cfg *config.Config, dir, manifest string, engine *rules.Engine, current ...func() *config.Config) *update.Updater {
	t.Helper()
	cfg.Subscribe = config.Subscribe{Enabled: true, Dir: filepath.Join(dir, "update"), Sources: []config.SubscribeSource{{Name: "test", URL: manifest, Enabled: true}}}
	u, _ := buildUpdater(cfg, filepath.Join(dir, "config.json"), engine, current...)
	if u == nil || u.Options().ValidateCandidate == nil {
		t.Fatal("host preflight is not wired")
	}
	return u
}

func hostAssertInstalledUnchanged(t *testing.T, u *update.Updater, before *update.Status, engine *rules.Engine, items []rules.RuleInfo) {
	t.Helper()
	after, err := u.Status()
	if err != nil {
		t.Fatal(err)
	}
	if after.Version != before.Version || !reflect.DeepEqual(after.History, before.History) || !reflect.DeepEqual(after.Files, before.Files) || after.PreviousVersion != before.PreviousVersion {
		t.Fatalf("failed preflight changed installation: before=%+v after=%+v", before, after)
	}
	if !reflect.DeepEqual(items, engine.Items("", "", 0)) {
		t.Fatal("preflight changed live engine")
	}
}

func hostAssertDecision(t *testing.T, engine *rules.Engine, path, id string, status int) {
	t.Helper()
	transaction := tx.New()
	if err := transaction.Populate(httptest.NewRequest("GET", "http://example.test"+path, nil), "s1", "", nil, 1024); err != nil {
		t.Fatal(err)
	}
	engine.Evaluate(transaction, 1)
	if transaction.RuleID != id || transaction.Status != status {
		t.Fatalf("decision %s = %s/%d, want %s/%d", path, transaction.RuleID, transaction.Status, id, status)
	}
}

func TestHostUpdatePreflightRejectsBeforeInstallAndRollsBack(t *testing.T) {
	dir := t.TempDir()
	feed := filepath.Join(dir, "feed")
	manifest := hostFeed(t, feed, "2026.12.20-1", hostCandidate("rules.conf", processOldRule))
	cfg := validConfig(t)
	path := filepath.Join(dir, "active", "rules.conf")
	cfg.Rules.Files = []string{path}
	engine := rules.New(rules.Options{})
	u := hostUpdater(t, cfg, dir, manifest, engine)
	if res, err := u.Update(context.Background()); err != nil || res == nil || !res.Updated {
		t.Fatalf("valid A: %+v %v", res, err)
	}
	if got := engine.Items("process-", "", 0); len(got) != 1 || got[0].ID != "process-old" {
		t.Fatalf("A not live: %+v", got)
	}
	hostAssertDecision(t, engine, "/old", "process-old", 451)
	engine.SetDisabled([]string{"future"})
	statsBefore := engine.Stats()
	before, err := u.Status()
	if err != nil {
		t.Fatal(err)
	}
	stateBefore := hostRead(t, filepath.Join(u.Options().Root, "state.json"))
	items := engine.Items("", "", 0)
	hostFeed(t, feed, "2026.12.20-2", hostCandidate("rules.conf", processNewRule+"\n"+`SecRule REQUEST_URI "@rx [" "id:invalid,phase:1,deny"`))
	for _, stage := range []bool{false, true} {
		var err error
		if stage {
			_, err = u.Stage(context.Background())
		} else {
			_, err = u.Update(context.Background())
		}
		if err == nil {
			t.Fatal("invalid B accepted")
		}
		hostAssertInstalledUnchanged(t, u, before, engine, items)
		if !reflect.DeepEqual(statsBefore, engine.Stats()) || !reflect.DeepEqual(engine.DisabledIDs(), []string{"future"}) {
			t.Fatal("rejected preflight changed engine stats or disabled IDs")
		}
		hostAssertDecision(t, engine, "/old", "process-old", 451)
		if hostRead(t, path) != processOldRule {
			t.Fatal("invalid B replaced active A")
		}
		if hostRead(t, filepath.Join(u.Options().Root, "state.json")) != stateBefore {
			t.Fatal("invalid B changed installed state bytes")
		}
		if _, err := os.Stat(filepath.Join(u.Options().Root, "versions", "2026.12.20-2")); !os.IsNotExist(err) {
			t.Fatalf("invalid B promoted snapshot: %v", err)
		}
	}
	hostFeed(t, feed, "2026.12.20-3", hostCandidate("rules.conf", processNewRule))
	if res, err := u.Stage(context.Background()); err != nil || res == nil || res.Candidate == nil || res.Candidate.Version != "2026.12.20-3" {
		t.Fatalf("valid C staging: %+v %v", res, err)
	}
	hostAssertInstalledUnchanged(t, u, before, engine, items)
	if hostRead(t, path) != processOldRule {
		t.Fatal("valid staging changed live A")
	}
	if res, err := u.Update(context.Background()); err != nil || res == nil || !res.Updated {
		t.Fatalf("valid C: %+v %v", res, err)
	}
	if hostRead(t, path) != processNewRule {
		t.Fatal("C not installed")
	}
	hostAssertDecision(t, engine, "/new", "process-new", 429)
	if got := engine.Items("process-", "", 0); len(got) != 1 || got[0].ID != "process-new" {
		t.Fatalf("C not live: %+v", got)
	}
	if res, err := u.Rollback(context.Background()); err != nil || res == nil || res.Version != "2026.12.20-1" {
		t.Fatalf("rollback A: %+v %v", res, err)
	}
	if hostRead(t, path) != processOldRule {
		t.Fatal("A not restored")
	}
	hostAssertDecision(t, engine, "/old", "process-old", 451)
	if got := engine.Items("process-", "", 0); len(got) != 1 || got[0].ID != "process-old" {
		t.Fatalf("rollback not live: %+v", got)
	}
}

func TestHostUpdatePreflightRejectsUnconsumedAndRemoved(t *testing.T) {
	for _, scenario := range []string{"unconfigured", "semantic", "blacklist", "challenge", "removed", "local-invalid", "config-changed"} {
		t.Run(scenario, func(t *testing.T) {
			dir := t.TempDir()
			feed := filepath.Join(dir, "feed")
			manifest := hostFeed(t, feed, "2026.12.20-1", hostCandidate("rules.conf", processOldRule))
			cfg := validConfig(t)
			path := filepath.Join(dir, "active", "rules.conf")
			cfg.Rules.Files = []string{path}
			engine := rules.New(rules.Options{})
			active := cfg
			u := hostUpdater(t, cfg, dir, manifest, engine, func() *config.Config { return active })
			if _, err := u.Update(context.Background()); err != nil {
				t.Fatal(err)
			}
			before, err := u.Status()
			if err != nil {
				t.Fatal(err)
			}
			items := engine.Items("", "", 0)
			files := []update.CandidateFile{hostCandidate("rules.conf", processNewRule)}
			switch scenario {
			case "unconfigured":
				files = append(files, hostCandidate("not-loaded.conf", processOldRule))
			case "semantic", "blacklist", "challenge":
				files[0].Kind = subscribe.Kind(scenario)
			case "removed":
				newPath := filepath.Join(filepath.Dir(path), "new.conf")
				cfg.Rules.Files = append(cfg.Rules.Files, newPath)
				files = []update.CandidateFile{hostCandidate("new.conf", processNewRule)}
			case "local-invalid":
				local := filepath.Join(dir, "operator", "local.conf")
				hostWrite(t, local, `SecRule REQUEST_URI "@rx [" "id:local-bad,phase:1,deny"`)
				cfg.Rules.Files = append(cfg.Rules.Files, local)
			case "config-changed":
				next := *cfg
				next.Rules.Files = []string{filepath.Join(dir, "elsewhere", "rules.conf")}
				active = &next
			}
			hostFeed(t, feed, "2026.12.20-2", files...)
			if _, err := u.Update(context.Background()); err == nil {
				t.Fatal("unconsumed/incomplete set accepted")
			}
			hostAssertInstalledUnchanged(t, u, before, engine, items)
			if hostRead(t, path) != processOldRule {
				t.Fatal("failed update changed active rules")
			}
		})
	}
}

func TestHostUpdatePreflightUsesCurrentConfigOnSameVersionAndRollback(t *testing.T) {
	dir := t.TempDir()
	feed := filepath.Join(dir, "feed")
	manifest := hostFeed(t, feed, "2026.12.20-1", hostCandidate("rules.conf", processOldRule))
	cfg := validConfig(t)
	path := filepath.Join(dir, "active", "rules.conf")
	cfg.Rules.Files = []string{path}
	engine := rules.New(rules.Options{})
	active := cfg
	u := hostUpdater(t, cfg, dir, manifest, engine, func() *config.Config { return active })
	if _, err := u.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	hostFeed(t, feed, "2026.12.20-2", hostCandidate("rules.conf", processNewRule))
	if _, err := u.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	before, err := u.Status()
	if err != nil {
		t.Fatal(err)
	}
	items := engine.Items("", "", 0)
	for _, mode := range []string{"missing", "nil"} {
		if mode == "missing" {
			next := *cfg
			next.Rules.Files = append([]string{path}, filepath.Join(dir, "missing.conf"))
			active = &next
		} else {
			active = nil
		}
		if _, err := u.Update(context.Background()); err == nil {
			t.Fatal("same-version bypassed current-config preflight")
		}
		hostAssertInstalledUnchanged(t, u, before, engine, items)
		if _, err := u.Rollback(context.Background()); err == nil {
			t.Fatal("rollback bypassed current-config preflight")
		}
		hostAssertInstalledUnchanged(t, u, before, engine, items)
		if hostRead(t, path) != processNewRule {
			t.Fatal("rejected rollback changed C")
		}
	}
}

func TestHostUpdatePreflightSnapshotBoundsAndPaths(t *testing.T) {
	for _, scenario := range []string{"duplicate-candidate", "duplicate-config", "oversize", "batch", "name", "cancelled", "empty-config", "case-mismatch"} {
		t.Run(scenario, func(t *testing.T) {
			dir := t.TempDir()
			cfg := validConfig(t)
			cfg.Rules.Files = []string{filepath.Join(dir, "rules.conf")}
			snapshot := update.CandidateSnapshot{Files: []update.CandidateFile{hostCandidate("rules.conf", processNewRule)}}
			ctx := context.Background()
			switch scenario {
			case "duplicate-candidate":
				snapshot.Files = append(snapshot.Files, snapshot.Files[0])
			case "duplicate-config":
				cfg.Rules.Files = append(cfg.Rules.Files, cfg.Rules.Files[0])
			case "oversize":
				snapshot.Files[0].Data = []byte("#" + strings.Repeat("x", maxRuleFileBytes))
			case "batch":
				for i := 0; i < 5; i++ {
					name := fmt.Sprintf("large-%d.conf", i)
					cfg.Rules.Files = append(cfg.Rules.Files, filepath.Join(dir, name))
					snapshot.Files = append(snapshot.Files, hostCandidate(name, "#"+strings.Repeat("x", 7<<20)))
				}
			case "name":
				snapshot.Files[0].Name = "../rules.conf"
			case "empty-config":
				cfg.Rules.Files = nil
			case "case-mismatch":
				cfg.Rules.Files[0] = filepath.Join(dir, "Rules.conf")
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if err := validateUpdateCandidate(ctx, cfg, dir, snapshot); err == nil {
				t.Fatal("invalid snapshot accepted")
			}
		})
	}
	dir := t.TempDir()
	cfg := validConfig(t)
	cfg.Rules.Files = []string{filepath.Join(dir, "rules.conf")}
	// An unreferenced old managed file may be deleted; its invalid old bytes
	// must not be parsed as part of the prospective set.
	hostWrite(t, filepath.Join(dir, "retired.conf"), "not a rule")
	snapshot := update.CandidateSnapshot{Files: []update.CandidateFile{hostCandidate("rules.conf", processNewRule)}, RemovedNames: []string{"retired.conf"}}
	if err := validateUpdateCandidate(context.Background(), cfg, dir, snapshot); err != nil {
		t.Fatalf("safe removal rejected: %v", err)
	}
}

func TestHostUpdatePreflightRejectsDiskOperatorsNotTextMentions(t *testing.T) {
	for _, op := range []string{"pmFromFile", "pmf", "ipMatchFromFile"} {
		for _, retained := range []bool{false, true} {
			for _, chained := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/retained=%t/chain=%t", op, retained, chained), func(t *testing.T) {
					dir := t.TempDir()
					cfg := validConfig(t)
					cfg.Rules.Files = []string{filepath.Join(dir, "rules.conf")}
					hostWrite(t, filepath.Join(dir, "data.txt"), "127.0.0.1\n")
					body := fmt.Sprintf(`SecRule REMOTE_ADDR "@%s data.txt" "id:file-op,phase:1,deny"`, op)
					if chained {
						body = `SecRule REQUEST_URI "@streq /new" "id:chain-start,phase:1,deny,chain"` + "\n" + fmt.Sprintf(`SecRule REMOTE_ADDR "@%s data.txt" "t:none"`, op)
					}
					file := hostCandidate("rules.conf", body)
					if retained {
						local := filepath.Join(dir, "local.conf")
						hostWrite(t, local, body)
						cfg.Rules.Files = append(cfg.Rules.Files, local)
						file = hostCandidate("rules.conf", processNewRule)
					}
					err := validateUpdateCandidate(context.Background(), cfg, dir, update.CandidateSnapshot{Files: []update.CandidateFile{file}})
					if err == nil || !strings.Contains(err.Error(), "disk-dependent") {
						t.Fatalf("disk operator accepted or wrong reason: %v", err)
					}
				})
			}
		}
	}
	dir := t.TempDir()
	cfg := validConfig(t)
	cfg.Rules.Files = []string{filepath.Join(dir, "rules.conf")}
	body := "# @pmFromFile missing.txt\n" + `SecRule REQUEST_URI "@contains @pmf" "id:literal,phase:1,deny,msg:'@ipMatchFromFile'"`
	if err := validateUpdateCandidate(context.Background(), cfg, dir, update.CandidateSnapshot{Files: []update.CandidateFile{hostCandidate("rules.conf", body)}}); err != nil {
		t.Fatalf("operator text mention rejected: %v", err)
	}
}

func TestHostUpdatePreflightPreservesLogicalBuiltinOverride(t *testing.T) {
	for _, relative := range []bool{false, true} {
		t.Run(fmt.Sprintf("relative=%t", relative), func(t *testing.T) {
			dir := t.TempDir()
			t.Chdir(dir)
			cfg := validConfig(t)
			name := "10-protocol.conf"
			path := filepath.Join(dir, name)
			if relative {
				path = name
			}
			cfg.Rules.Files = []string{path}
			snapshot := update.CandidateSnapshot{Files: []update.CandidateFile{hostCandidate(name, processNewRule)}}
			if err := validateUpdateCandidate(context.Background(), cfg, dir, snapshot); err != nil {
				t.Fatal(err)
			}
			hostWrite(t, filepath.Join(dir, name), processNewRule)
			got, err := prepareRules(cfg)
			if err != nil {
				t.Fatal(err)
			}
			wantFiles := ruleset.Load()
			wantFiles[path] = processNewRule
			want, err := rules.Compile(wantFiles)
			if err != nil {
				t.Fatal(err)
			}
			e1, e2 := rules.New(rules.Options{}), rules.New(rules.Options{})
			e1.Replace(got)
			e2.Replace(want)
			if !reflect.DeepEqual(e1.Items("", "", 0), e2.Items("", "", 0)) {
				t.Fatal("logical builtin override changed")
			}
		})
	}
}

func TestHostUpdatePreflightRejectsFilesystemAliases(t *testing.T) {
	for _, mode := range []string{"removed-symlink", "changed-symlink", "ancestor-symlink", "removed-hardlink", "changed-hardlink"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			live := filepath.Join(dir, "live")
			a, b := filepath.Join(live, "a.conf"), filepath.Join(live, "b.conf")
			hostWrite(t, a, processOldRule)
			hostWrite(t, b, processOldRule)
			alias := filepath.Join(dir, "alias.conf")
			var err error
			switch {
			case mode == "ancestor-symlink":
				link := filepath.Join(dir, "alias-dir")
				err = os.Symlink(live, link)
				alias = filepath.Join(link, "b.conf")
			case strings.HasSuffix(mode, "hardlink"):
				err = os.Link(b, alias)
			default:
				err = os.Symlink(b, alias)
			}
			if err != nil {
				t.Skipf("filesystem link unavailable: %v", err)
			}
			cfg := validConfig(t)
			cfg.Rules.Files = []string{a, alias}
			snapshot := update.CandidateSnapshot{Files: []update.CandidateFile{hostCandidate("a.conf", processNewRule)}, RemovedNames: []string{"b.conf"}}
			if strings.HasPrefix(mode, "changed") {
				cfg.Rules.Files = append(cfg.Rules.Files, b)
				snapshot.RemovedNames = nil
				snapshot.Files = append(snapshot.Files, hostCandidate("b.conf", processNewRule))
			}
			err = validateUpdateCandidate(context.Background(), cfg, live, snapshot)
			if err == nil || (!strings.Contains(err.Error(), "symlink") && !strings.Contains(err.Error(), "aliases managed")) {
				t.Fatalf("filesystem alias not rejected: %v", err)
			}
		})
	}
}
