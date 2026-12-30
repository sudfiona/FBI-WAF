package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"fbiwaf/internal/subscribe"
)

// dirDigest hashes every file under dir (name + content), so a test can prove a
// failed update left the live directory byte-for-byte untouched.
func dirDigest(t *testing.T, dir string) string {
	t.Helper()
	var names []string
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("读取 %s: %v", dir, err)
	}
	for _, e := range entries {
		if !e.IsDir() {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	h := sha256.New()
	for _, n := range names {
		b, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			t.Fatalf("读取 %s: %v", n, err)
		}
		h.Write([]byte(n))
		h.Write([]byte{0})
		h.Write(b)
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// seedInstalled version installs v1 into a fresh root and returns the root and
// the digest of the live files.
func seedInstalled(t *testing.T) (root, digest string) {
	t.Helper()
	root = t.TempDir()
	feed := filepath.Join(root, "_feed")
	mp := writeFeed(t, feed, "2026.12.14-1", fourKinds("v1"), "")
	up := newTestUpdater(t, filepath.Join(root, "data"), mp)
	if _, err := up.Update(context.Background()); err != nil {
		t.Fatalf("准备已安装状态失败: %v", err)
	}
	return root, dirDigest(t, filepath.Join(root, "data", "current"))
}

// TestOfflineLocalSourceMissing covers the OFFLINE gate for a file:// source
// that does not exist: the update fails and the installed files keep their
// digest.
func TestOfflineLocalSourceMissing(t *testing.T) {
	root, before := seedInstalled(t)

	up := newTestUpdater(t, filepath.Join(root, "data"), "file:///nonexistent/x.conf")
	res, err := up.Update(context.Background())
	if err == nil {
		t.Fatalf("file:// 源不存在时应失败，结果: %+v", res)
	}
	if after := dirDigest(t, filepath.Join(root, "data", "current")); after != before {
		t.Fatalf("失败后活文件被改动: %s -> %s", before, after)
	}
	if st, serr := up.Status(); serr != nil {
		t.Fatalf("Status: %v", serr)
	} else if st.Version == "" || st.LastError == "" {
		t.Fatalf("失败应记录 LastError 且保留已安装版本: %+v", st)
	}
	t.Logf("OFFLINE(file:// 不存在): err=%v, 文件摘要前后一致 %s", err, before)
}

// TestOfflineConnRefused covers the OFFLINE gate for an unreachable http
// source: connection refused must surface as an error and leave files intact.
func TestOfflineConnRefused(t *testing.T) {
	root, before := seedInstalled(t)

	up, err := New(Options{
		Root:     filepath.Join(root, "data"),
		Manifest: "http://127.0.0.1:1/x.conf",
		Retries:  2,
		Backoff:  time.Millisecond,
		Logf:     func(string, ...any) {},
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := up.Update(context.Background())
	if err == nil {
		t.Fatalf("连不上时应失败，结果: %+v", res)
	}
	if after := dirDigest(t, filepath.Join(root, "data", "current")); after != before {
		t.Fatalf("失败后活文件被改动: %s -> %s", before, after)
	}
	attempts := 0
	if res != nil {
		attempts = res.Attempts
	}
	// The error text carries the attempt count: the manifest fetch is retried
	// per Options.Retries before Update gives up.
	t.Logf("OFFLINE(连接被拒): err=%v, result=%v, Attempts=%d, 文件摘要前后一致 %s", err, res != nil, attempts, before)
}

// TestFixtureCoversAllFourKinds pins the four-kind fixture itself: one item per
// hot-updatable kind lands in the live directory under its own name.
func TestFixtureCoversAllFourKinds(t *testing.T) {
	root := t.TempDir()
	feed := filepath.Join(root, "_feed")
	mp := writeFeed(t, feed, "2026.12.14-1", fourKinds("v1"), "")
	up := newTestUpdater(t, filepath.Join(root, "data"), mp)
	res, err := up.Update(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]subscribe.Kind{
		"rules-20-attack":   subscribe.KindRules,
		"semantic-features": subscribe.KindSemantic,
		"ip-lists":          subscribe.KindBlacklist,
		"challenge-pool":    subscribe.KindChallenge,
	}
	got := map[string]subscribe.Kind{}
	for _, f := range res.Files {
		got[f.ID] = f.Kind
	}
	for id, kind := range want {
		if got[id] != kind {
			t.Fatalf("四类 fixture 缺 %s(%s)，实际 %v", id, kind, got)
		}
		if _, err := os.Stat(filepath.Join(root, "data", "current", id)); err != nil {
			t.Fatalf("活文件 %s 未落盘: %v", id, err)
		}
	}
	if len(got) != len(want) {
		t.Fatalf("文件数不符: %v", got)
	}
	t.Logf("四类落盘: %v", got)
}
