package probe

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Fixture opener tests traversal/hash/budget/diff on every platform. It does not
// claim to validate Linux O_NOFOLLOW; that boundary has Linux-only tests.
func fixtureOpen(r watchRoot, rel string, _ bool) (*os.File, error) {
	return os.Open(filepath.Join(r.path, rel))
}
func fixtureWatcher(t *testing.T, directory bool) (*Watcher, string) {
	t.Helper()
	root := t.TempDir()
	if !directory {
		root = filepath.Join(root, "critical.txt")
		if e := os.WriteFile(root, []byte("baseline"), 0600); e != nil {
			t.Fatal(e)
		}
	}
	return &Watcher{cfg: WatchConfig{MaxFiles: 10, MaxEntries: 20, MaxFileBytes: 100, MaxScanBytes: 1000, Interval: time.Second}, roots: []watchRoot{{path: root, directory: directory}}, previous: map[string]fileState{}}, root
}
func TestFixtureHashDiffBaselineAndPrivacy(t *testing.T) {
	w, root := fixtureWatcher(t, true)
	file := filepath.Join(root, "a.php")
	os.WriteFile(file, []byte("safe"), 0600)
	if ev, e := w.scan(context.Background(), fixtureOpen); e != nil || len(ev) != 0 {
		t.Fatal(ev, e)
	}
	if ev, e := w.scan(context.Background(), fixtureOpen); e != nil || len(ev) != 0 {
		t.Fatal(ev, e)
	}
	os.WriteFile(file, []byte("<?php eval($x);"), 0600)
	os.WriteFile(filepath.Join(root, "new.txt"), []byte("new"), 0600)
	ev, e := w.scan(context.Background(), fixtureOpen)
	if e != nil || len(ev) != 2 {
		t.Fatal(ev, e)
	}
	high := 0
	for _, event := range ev {
		if event.RiskLevel == High {
			high++
		}
		if event.ClientIP != "" || !event.IsMirrorTraffic || !strings.HasPrefix(event.TraceID, "hips-") || strings.Contains(event.Path, "a.php") || strings.Contains(event.Statement, "eval(") {
			t.Fatal(event)
		}
	}
	if high != 1 {
		t.Fatal(ev)
	}
	os.Remove(file)
	ev, e = w.scan(context.Background(), fixtureOpen)
	if e != nil || len(ev) != 1 || ev[0].EventType != "file_deleted" {
		t.Fatal(ev, e)
	}
}
func TestFixtureBudgetsDoNotReplaceBaseline(t *testing.T) {
	w, root := fixtureWatcher(t, true)
	file := filepath.Join(root, "a")
	os.WriteFile(file, []byte("a"), 0600)
	w.scan(context.Background(), fixtureOpen)
	old := w.previous["root0/a"].hash
	os.WriteFile(file, []byte(strings.Repeat("x", 101)), 0600)
	if _, e := w.scan(context.Background(), fixtureOpen); e == nil {
		t.Fatal("file byte limit")
	}
	if w.previous["root0/a"].hash != old {
		t.Fatal("baseline replaced")
	}
	os.WriteFile(file, []byte("changed"), 0600)
	w.cfg.MaxScanBytes = 1
	if _, e := w.scan(context.Background(), fixtureOpen); e == nil {
		t.Fatal("scan budget")
	}
	w.cfg.MaxScanBytes = 100
	w.cfg.MaxFiles = 1
	os.WriteFile(filepath.Join(root, "b"), []byte("b"), 0600)
	if _, e := w.scan(context.Background(), fixtureOpen); e == nil {
		t.Fatal("file count")
	}
	w.cfg.MaxFiles = 10
	w.cfg.MaxEntries = 1
	if _, e := w.scan(context.Background(), fixtureOpen); e == nil {
		t.Fatal("entry count")
	}
	w.cfg.MaxEntries = 100
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := w.scan(cancelled, fixtureOpen); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	if _, e := w.scan(context.Background(), func(watchRoot, string, bool) (*os.File, error) { return nil, errors.New("fixture unreadable") }); e == nil {
		t.Fatal("failed open")
	}
}
func TestFixtureCriticalFileDeletionAndDepth(t *testing.T) {
	w, file := fixtureWatcher(t, false)
	opener := func(r watchRoot, _ string, _ bool) (*os.File, error) { return os.Open(r.path) }
	w.scan(context.Background(), opener)
	os.WriteFile(file, []byte("changed"), 0600)
	ev, e := w.scan(context.Background(), opener)
	if e != nil || len(ev) != 1 || ev[0].RiskLevel != High {
		t.Fatal(ev, e)
	}
	os.Remove(file)
	ev, e = w.scan(context.Background(), opener)
	if e != nil || len(ev) != 1 || ev[0].EventType != "file_deleted" || ev[0].RiskLevel != High {
		t.Fatal(ev, e)
	}
	deep, root := fixtureWatcher(t, true)
	path := root
	for i := 0; i < 34; i++ {
		path = filepath.Join(path, "d")
	}
	if e := os.MkdirAll(path, 0700); e != nil {
		t.Fatal(e)
	}
	deep.cfg.MaxEntries = 100
	if _, e := deep.scan(context.Background(), fixtureOpen); e == nil {
		t.Fatal("unbounded depth")
	}
}
func TestWebshellLiteralSignatures(t *testing.T) {
	for _, s := range []string{"<?php eval($x);", "<?PHP shell_exec($x);", "Runtime.getRuntime().exec(x)", "WScript.Shell"} {
		if !webshellPattern([]byte(s)) {
			t.Fatal(s)
		}
	}
	for _, s := range []string{"hello", "eval(x)", "<?php echo 'hello';"} {
		if webshellPattern([]byte(s)) {
			t.Fatal(s)
		}
	}
}
