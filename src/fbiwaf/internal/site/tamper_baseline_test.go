package site

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"fbiwaf/internal/config"
	"fbiwaf/internal/rules"
)

func TestTamperApprovalIOFailureKeepsCommittedBaseline(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "baseline.json")
	tp, err := OpenTamper(file)
	if err != nil {
		t.Fatal(err)
	}
	old := []byte("reviewed content")
	if err := tp.Approve("/index.html", old); err != nil {
		t.Fatal(err)
	}
	before := tp.Snapshot()
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	// A directory cannot be replaced by the temporary regular file. This
	// exercises rename failure on Windows as well as privileged POSIX runners.
	backup := filepath.Join(dir, "before.json")
	if err := os.Rename(file, backup); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(file, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := tp.Approve("/index.html", []byte("uncommitted")); err == nil {
		t.Fatal("rename failure was accepted")
	}
	if err := tp.Approve("/new.html", []byte("uncommitted")); err == nil {
		t.Fatal("failed new entry was accepted")
	}
	if !reflect.DeepEqual(before, tp.Snapshot()) || tp.Check("/index.html", old, false) != TamperOK {
		t.Fatal("failed approval changed committed memory")
	}
	if tp.Check("/new.html", nil, false) != TamperNew {
		t.Fatal("failed approval published new path")
	}
	onDisk, err := os.ReadFile(backup)
	if err != nil || string(onDisk) != string(raw) {
		t.Fatalf("old disk baseline changed: %v", err)
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(backup, file); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenTamper(file)
	if err != nil || !reflect.DeepEqual(before, reopened.Snapshot()) {
		t.Fatalf("restart lost prior baseline: %v", err)
	}
	matches, err := filepath.Glob(filepath.Join(dir, ".tamper-*.tmp"))
	if err != nil || len(matches) != 0 {
		t.Fatalf("temporary files leaked: %v %v", matches, err)
	}
}

func TestTamperConcurrentApprovalsPersistCompleteSnapshot(t *testing.T) {
	file := filepath.Join(t.TempDir(), "baseline.json")
	tp, err := OpenTamper(file)
	if err != nil {
		t.Fatal(err)
	}
	const count = 48
	var wg sync.WaitGroup
	start := make(chan struct{})
	errs := make(chan error, count)
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			errs <- tp.Approve(fmt.Sprintf("/page-%d.html", i), []byte(fmt.Sprintf("body %d", i)))
		}(i)
	}
	close(start)
	// Snapshot and Check run concurrently with disk commits.
	for i := 0; i < count; i++ {
		_ = tp.Snapshot()
		_ = tp.Check("/page-0.html", []byte("body 0"), false)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	reopened, err := OpenTamper(file)
	if err != nil {
		t.Fatal(err)
	}
	if tp.Len() != count || !reflect.DeepEqual(tp.Snapshot(), reopened.Snapshot()) {
		t.Fatal("concurrent disk snapshot differs from committed memory")
	}
	for i := 0; i < count; i++ {
		if reopened.Check(fmt.Sprintf("/page-%d.html", i), []byte(fmt.Sprintf("body %d", i)), false) != TamperOK {
			t.Fatalf("restart lost approval %d", i)
		}
	}
}

func TestTamperStrictBaselineValidation(t *testing.T) {
	hash := strings.Repeat("a", 64)
	cases := map[string]string{
		"empty": "", "null": "null", "array": "[]", "trailing": "{} {}",
		"duplicate":  fmt.Sprintf(`{"/a":"%s","/a":"%s"}`, hash, hash),
		"relative":   fmt.Sprintf(`{"relative":"%s"}`, hash),
		"traversal":  fmt.Sprintf(`{"/a/../b":"%s"}`, hash),
		"control":    fmt.Sprintf(`{"/a\u0000":"%s"}`, hash),
		"backslash":  fmt.Sprintf(`{"/a\\b":"%s"}`, hash),
		"short hash": `{"/a":"abcd"}`, "nonhex": `{"/a":"` + strings.Repeat("z", 64) + `"}`,
		"wrong type": `{"/a":{}}`, "bad utf8": "{\"/a\xff\":\"" + hash + "\"}",
	}
	longPath, _ := json.Marshal("/" + strings.Repeat("x", maxTamperPath))
	cases["long path"] = "{" + string(longPath) + `:"` + hash + `"}`
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "baseline.json")
			if err := os.WriteFile(file, []byte(raw), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := OpenTamper(file); err == nil {
				t.Fatal("invalid baseline accepted")
			}
		})
	}
	t.Run("compatible object", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "baseline.json")
		if err := os.WriteFile(file, []byte(`{"/index.html":"`+strings.ToUpper(hash)+`"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		tp, err := OpenTamper(file)
		if err != nil || tp.Snapshot()["/index.html"] != hash {
			t.Fatalf("compatible SHA-256 object rejected: %v", err)
		}
	})
	for _, path := range []string{"", "relative", "/a/../b", "/a\x00", "/a\\b"} {
		tp, _ := OpenTamper(filepath.Join(t.TempDir(), "baseline.json"))
		if err := tp.Approve(path, nil); err == nil || tp.Len() != 0 {
			t.Fatalf("invalid approval path %q accepted", path)
		}
	}
}

func TestTamperBaselineLimits(t *testing.T) {
	t.Run("bytes", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "baseline.json")
		f, err := os.Create(file)
		if err != nil {
			t.Fatal(err)
		}
		err = f.Truncate(maxTamperBytes + 1)
		closeErr := f.Close()
		if err != nil || closeErr != nil {
			t.Fatalf("create oversized file: %v %v", err, closeErr)
		}
		if _, err := OpenTamper(file); err == nil {
			t.Fatal("oversized baseline accepted")
		}
	})
	t.Run("entries", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "baseline.json")
		m := make(map[string]string, maxTamperEntries+1)
		for i := 0; i <= maxTamperEntries; i++ {
			m[fmt.Sprintf("/%d", i)] = strings.Repeat("a", 64)
		}
		raw, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenTamper(file); err == nil {
			t.Fatal("too many baseline entries accepted")
		}
		delete(m, fmt.Sprintf("/%d", maxTamperEntries))
		tp := &Tamper{file: file, base: m}
		if err := tp.Approve("/overflow", nil); err == nil || tp.Len() != maxTamperEntries {
			t.Fatal("approval exceeded entry cap")
		}
	})
	t.Run("serialized approval bytes", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "baseline.json")
		m := make(map[string]string)
		for i := 0; i < 4200; i++ {
			m[fmt.Sprintf("/%04d/", i)+strings.Repeat("x", 4000)] = strings.Repeat("a", 64)
		}
		tp := &Tamper{file: file, base: m}
		if err := tp.Approve("/overflow", nil); err == nil {
			t.Fatal("approval wrote an oversized baseline")
		}
		if tp.Len() != len(m) {
			t.Fatal("oversized approval changed memory")
		}
		if _, err := os.Stat(file); !os.IsNotExist(err) {
			t.Fatalf("oversized approval wrote disk: %v", err)
		}
	})
}

func TestTamperSiteStorageUsesStableIDAndIgnoresLegacyCollision(t *testing.T) {
	t.Setenv("FBIWAF_DATA_DIR", t.TempDir())
	nameA, nameB := "站点A", "測試A"
	if safeFileName(nameA) != safeFileName(nameB) {
		t.Fatal("test names must collide under the legacy sanitizer")
	}
	legacy := filepath.Join(dataDir(), "tamper-"+safeFileName(nameA)+".json")
	old, _ := OpenTamper(legacy)
	if err := old.Approve("/index.html", []byte("legacy")); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Sites = []config.Site{
		{ID: "stable/a", Name: nameA, Upstream: "http://127.0.0.1:8080", Tamper: true},
		{ID: "stable?a", Name: nameB, Upstream: "http://127.0.0.1:8081", Tamper: true},
	}
	r := New(cfg, rules.New(rules.Options{}), nil)
	t.Cleanup(r.Close)
	sites := r.Sites()
	if len(sites) != 2 || sites[0].tamper == nil || sites[1].tamper == nil {
		t.Fatal("tamper did not initialize")
	}
	if sites[0].tamper.file == sites[1].tamper.file || sites[0].tamper.Len() != 0 || sites[1].tamper.Len() != 0 {
		t.Fatal("legacy collision shared or imported a baseline")
	}
	if err := r.ApproveBaseline("stable/a", "/index.html", []byte("approved A")); err != nil {
		t.Fatal(err)
	}
	if sites[1].tamper.Check("/index.html", []byte("approved A"), false) != TamperNew {
		t.Fatal("another site's approval was trusted")
	}
	cfg.Sites[0].Name = "renamed display name"
	r.Reload(cfg)
	if r.Sites()[0].tamper.Check("/index.html", []byte("approved A"), false) != TamperOK {
		t.Fatal("display-name change lost stable-ID baseline")
	}
	if name := tamperFileName("../../a"); filepath.Base(name) != name || name != tamperFileName("../../a") {
		t.Fatalf("unsafe or unstable storage name: %q", name)
	}
}

func TestTamperRuntimeApprovalAndReloadKeepCurrentBaseline(t *testing.T) {
	t.Setenv("FBIWAF_DATA_DIR", t.TempDir())
	cfg := config.Default()
	cfg.Sites = []config.Site{{ID: "tamper-reload", Name: "tamper-reload", Upstream: "http://127.0.0.1:8080", Tamper: true}}
	r := New(cfg, rules.New(rules.Options{}), nil)
	t.Cleanup(r.Close)
	var wg sync.WaitGroup
	errs := make(chan error, 24)
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if i%2 == 0 {
				errs <- r.ReloadChecked(cfg)
			} else {
				errs <- r.ApproveBaseline("tamper-reload", fmt.Sprintf("/%d", i), []byte("reviewed"))
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	tp := r.Sites()[0].tamper
	reopened, err := OpenTamper(tp.file)
	if err != nil || tp.Len() != 12 || !reflect.DeepEqual(tp.Snapshot(), reopened.Snapshot()) {
		t.Fatalf("reload published a stale baseline: %v", err)
	}
}
