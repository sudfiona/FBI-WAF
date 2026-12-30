//go:build linux

package probe

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWatchChangesAndNoSymlinkEscape(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	file := filepath.Join(root, "index.php")
	os.WriteFile(file, []byte("baseline"), 0600)
	os.WriteFile(filepath.Join(outside, "secret"), []byte("<?php eval($x);"), 0600)
	if e := os.Symlink(outside, filepath.Join(root, "escape")); e != nil {
		t.Fatal(e)
	}
	w, e := NewWatcher(WatchConfig{Roots: []string{root}})
	if e != nil {
		t.Fatal(e)
	}
	defer w.Close()
	if ev, e := w.Scan(context.Background()); e != nil || len(ev) != 0 {
		t.Fatal(ev, e)
	}
	os.WriteFile(file, []byte("<?php eval($x);"), 0600)
	ev, e := w.Scan(context.Background())
	if e != nil || len(ev) != 1 || ev[0].RiskLevel != High || ev[0].ClientIP != "" || !ev[0].IsMirrorTraffic {
		t.Fatal(ev, e)
	}
	if strings.Contains(ev[0].Path, "index.php") {
		t.Fatal("raw path exposed")
	}
	os.Remove(file)
	ev, e = w.Scan(context.Background())
	if e != nil || len(ev) != 1 || ev[0].EventType != "file_deleted" {
		t.Fatal(ev, e)
	}
	// Refuse symlinks even in ancestors of explicitly configured roots.
	if w, e := NewWatcher(WatchConfig{Roots: []string{filepath.Join(root, "escape")}}); e == nil {
		w.Close()
		t.Fatal("symlink root accepted")
	}
}
func TestWatchBudgetsAndIncompleteBaseline(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "a")
	os.WriteFile(file, []byte("a"), 0600)
	w, e := NewWatcher(WatchConfig{Roots: []string{root}, MaxFiles: 1, MaxEntries: 2, MaxFileBytes: 4, MaxScanBytes: 4})
	if e != nil {
		t.Fatal(e)
	}
	defer w.Close()
	w.Scan(context.Background())
	os.WriteFile(file, []byte("oversized"), 0600)
	if ev, e := w.Scan(context.Background()); e == nil || len(ev) != 0 {
		t.Fatal(ev, e)
	}
	os.WriteFile(file, []byte("b"), 0600)
	ev, e := w.Scan(context.Background())
	if e != nil || len(ev) != 1 {
		t.Fatal(ev, e)
	}
	os.WriteFile(filepath.Join(root, "b"), []byte("b"), 0600)
	if _, e = w.Scan(context.Background()); e == nil {
		t.Fatal("file count unbounded")
	}
}
