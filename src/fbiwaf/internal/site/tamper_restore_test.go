package site

import (
	"path/filepath"
	"testing"
)

func TestTamperAutoRestoreSnapshot(t *testing.T) {
	tmp := t.TempDir()
	tp, err := OpenTamper(filepath.Join(tmp, "tamper.json"))
	if err != nil {
		t.Fatal(err)
	}
	store := NewTamperRestoreStore()

	clean := []byte("<!doctype html><html><body>Official Home Page</body></html>")
	if err := tp.Approve("/index.html", clean); err != nil {
		t.Fatal(err)
	}
	hash := tp.Snapshot()["/index.html"]
	if !store.Store("site-1", "/index.html", hash, "text/html; charset=utf-8", clean) {
		t.Fatal("failed to store trusted copy")
	}

	// Modified response triggers TamperModified, and restore store serves approved copy
	altered := []byte("<!doctype html><html><body>Unexpected Modified Content</body></html>")
	if v := tp.Check("/index.html", altered, false); v != TamperModified {
		t.Fatalf("expected TamperModified, got %v", v)
	}
	restored, ok := store.Lookup("site-1", "/index.html")
	if !ok || string(restored.Body) != string(clean) || restored.Hash != hash {
		t.Fatalf("trusted copy mismatch: ok=%v body=%q", ok, string(restored.Body))
	}
}
