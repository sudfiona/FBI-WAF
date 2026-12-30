package update

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"fbiwaf/internal/subscribe"
)

// feedFile describes one file a test feed serves.
type feedFile struct {
	id   string
	url  string
	body string
	kind subscribe.Kind
}

func shaOf(b []byte) (string, int64) {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), int64(len(b))
}

// writeFeed lays out a local feed directory and returns the manifest path.
// When corrupt is non-empty, that item's sha256 is replaced by a digest that
// does not match its body, which is how the BADPKG path is exercised.
func writeFeed(t *testing.T, dir, version string, files []feedFile, corrupt string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	items := make([]subscribe.Item, 0, len(files))
	for _, f := range files {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, f.url)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, f.url), []byte(f.body), 0o644); err != nil {
			t.Fatal(err)
		}
		sum, size := shaOf([]byte(f.body))
		if f.id == corrupt {
			sum = strings.Repeat("0", 64)
		}
		items = append(items, subscribe.Item{ID: f.id, Kind: f.kind, URL: f.url, SHA256: sum, Size: size})
	}
	m := subscribe.Manifest{
		Version:     version,
		GeneratedAt: time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC),
		Channel:     "stable",
		Items:       items,
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	mp := filepath.Join(dir, "manifest.json")
	if err := os.WriteFile(mp, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return mp
}

// fourKinds returns one file per hot-updatable kind, using the "lists" alias for
// the blacklist so both spellings are exercised in the same feed.
func fourKinds(prefix string) []feedFile {
	return []feedFile{
		{id: "rules-20-attack", url: "files/rules-20-attack.conf", kind: subscribe.KindRules, body: prefix + "-rules\nSecRule ARGS \"@rx evil\" \"id:900001,deny\"\n"},
		{id: "semantic-features", url: "files/semantic-features.json", kind: subscribe.KindSemantic, body: prefix + `-semantic {"weight":1.5}` + "\n"},
		{id: "ip-lists", url: "files/ip-lists.txt", kind: subscribe.KindBlacklist, body: prefix + "-lists\n10.0.0.1\n"},
		{id: "challenge-pool", url: "files/challenge-pool.json", kind: subscribe.KindChallenge, body: prefix + `-challenge {"pool":[]}` + "\n"},
	}
}

func newTestUpdater(t *testing.T, root, manifest string) *Updater {
	t.Helper()
	up, err := New(Options{
		Root:     root,
		Manifest: manifest,
		Retries:  2,
		Backoff:  time.Millisecond,
		Logf:     func(string, ...any) {},
	})
	if err != nil {
		t.Fatal(err)
	}
	return up
}

func mustUpdate(t *testing.T, up *Updater) *Result {
	t.Helper()
	res, err := up.Update(context.Background())
	if err != nil {
		t.Fatalf("Update 失败: %v", err)
	}
	return res
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取 %s: %v", path, err)
	}
	return string(b)
}

func TestUpdateInstallsAllFourKinds(t *testing.T) {
	root := t.TempDir()
	feed := filepath.Join(root, "_feed")
	mp := writeFeed(t, feed, "2026.12.14-1", fourKinds("v1"), "")

	var logs bytes.Buffer
	var mu sync.Mutex
	up, err := New(Options{
		Root:     filepath.Join(root, "data"),
		Manifest: mp,
		Retries:  1,
		Backoff:  time.Millisecond,
		Logf: func(f string, a ...any) {
			mu.Lock()
			fmt.Fprintf(&logs, f+"\n", a...)
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	res := mustUpdate(t, up)
	if !res.Updated {
		t.Fatal("首次安装应报告已更新")
	}
	if res.Version != "2026.12.14-1" || res.Previous != "" {
		t.Fatalf("版本不对: %+v", res)
	}
	if len(res.Files) != 4 {
		t.Fatalf("文件数 = %d，期望 4", len(res.Files))
	}
	if res.Downloads != 4 {
		t.Fatalf("Downloads = %d，期望 4", res.Downloads)
	}

	for _, f := range fourKinds("v1") {
		got := readFile(t, filepath.Join(root, "data", "current", f.id))
		if got != f.body {
			t.Fatalf("%s 内容不符: %q", f.id, got)
		}
	}

	st, err := up.Status()
	if err != nil {
		t.Fatal(err)
	}
	if st.Version != "2026.12.14-1" || len(st.History) != 1 {
		t.Fatalf("状态不对: %+v", st)
	}
	if len(st.Files) != 4 {
		t.Fatalf("状态文件数 = %d", len(st.Files))
	}
	for _, f := range st.Files {
		if !f.OK {
			t.Fatalf("%s 校验未通过", f.ID)
		}
	}
	if st.Signed {
		t.Fatal("未配置公钥时 Signed 应为 false")
	}

	out := logs.String()
	if !strings.Contains(out, "未配置公钥，跳过验签") {
		t.Fatalf("日志缺少跳过验签的说明:\n%s", out)
	}
	if !strings.Contains(out, "解析后的最终地址") {
		t.Fatalf("日志缺少最终地址:\n%s", out)
	}
}

func TestUpdateUpToDateSkipsDownload(t *testing.T) {
	root := t.TempDir()
	mp := writeFeed(t, filepath.Join(root, "_feed"), "2026.12.14-1", fourKinds("v1"), "")
	up := newTestUpdater(t, filepath.Join(root, "data"), mp)

	mustUpdate(t, up)
	res := mustUpdate(t, up)
	if res.Updated {
		t.Fatal("第二次相同版本不应更新")
	}
	if !res.UpToDate {
		t.Fatal("第二次应报告 UpToDate")
	}
	if res.Downloads != 0 {
		t.Fatalf("无变更时不应下载，Downloads = %d", res.Downloads)
	}
}

func TestBadDigestDiscardsWholeBatch(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, "data")
	feed := filepath.Join(root, "_feed")

	mp := writeFeed(t, feed, "2026.12.14-1", fourKinds("v1"), "")
	up := newTestUpdater(t, data, mp)
	mustUpdate(t, up)

	before := map[string]string{}
	for _, f := range fourKinds("v1") {
		before[f.id] = readFile(t, filepath.Join(data, "current", f.id))
	}

	// v2 is corrupt: one item's digest does not match its body.
	mp2 := writeFeed(t, filepath.Join(root, "_feed2"), "2026.12.15-1", fourKinds("v2"), "semantic-features")
	up2 := newTestUpdater(t, data, mp2)
	if _, err := up2.Update(context.Background()); err == nil {
		t.Fatal("摘要不符应报错")
	} else if !strings.Contains(err.Error(), "摘要不符") {
		t.Fatalf("错误信息应指出摘要不符: %v", err)
	}

	for _, f := range fourKinds("v1") {
		got := readFile(t, filepath.Join(data, "current", f.id))
		if got != before[f.id] {
			t.Fatalf("%s 被破坏了：更新前 %q，更新后 %q", f.id, before[f.id], got)
		}
	}
	st, err := up2.Status()
	if err != nil {
		t.Fatal(err)
	}
	if st.Version != "2026.12.14-1" {
		t.Fatalf("失败后版本不应改变: %s", st.Version)
	}
	if st.LastError == "" {
		t.Fatal("失败原因应写进 lastError")
	}
	entries, err := os.ReadDir(tmpRoot(data))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("暂存目录应被清理，仍有 %d 个残留", len(entries))
	}
}

func TestRollbackRestoresPreviousVersion(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, "data")

	mp1 := writeFeed(t, filepath.Join(root, "_f1"), "2026.12.14-1", fourKinds("v1"), "")
	up1 := newTestUpdater(t, data, mp1)
	mustUpdate(t, up1)

	mp2 := writeFeed(t, filepath.Join(root, "_f2"), "2026.12.15-1", fourKinds("v2"), "")
	up2 := newTestUpdater(t, data, mp2)
	mustUpdate(t, up2)

	if got := readFile(t, filepath.Join(data, "current", "rules-20-attack")); !strings.HasPrefix(got, "v2-") {
		t.Fatalf("v2 未落盘: %q", got)
	}

	res, err := up2.Rollback(context.Background())
	if err != nil {
		t.Fatalf("回滚失败: %v", err)
	}
	if res.Version != "2026.12.14-1" || res.Previous != "2026.12.15-1" {
		t.Fatalf("回滚结果不对: %+v", res)
	}
	for _, f := range fourKinds("v1") {
		got := readFile(t, filepath.Join(data, "current", f.id))
		if got != f.body {
			t.Fatalf("回滚后 %s 内容不符: %q", f.id, got)
		}
	}
	st, err := up2.Status()
	if err != nil {
		t.Fatal(err)
	}
	if st.Version != "2026.12.14-1" {
		t.Fatalf("回滚后版本 = %s", st.Version)
	}
	if len(st.History) != 1 || st.History[0].Version != "2026.12.14-1" {
		t.Fatalf("回滚后历史应截断到 v1: %+v", st.History)
	}

	// Nothing older to roll back to now.
	up1b := newTestUpdater(t, data, mp1)
	if _, err := up1b.Rollback(context.Background()); !errors.Is(err, ErrNoRollback) {
		t.Fatalf("期望 ErrNoRollback，得到 %v", err)
	}
}

func TestConcurrentUpdatesDownloadOnce(t *testing.T) {
	root := t.TempDir()
	feedDir := filepath.Join(root, "_feed")
	writeFeed(t, feedDir, "2026.12.14-1", fourKinds("v1"), "")

	var manifestHits, fileHits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/manifest.json" {
			atomic.AddInt32(&manifestHits, 1)
			time.Sleep(80 * time.Millisecond) // widen the race window
			http.ServeFile(w, r, filepath.Join(feedDir, "manifest.json"))
			return
		}
		atomic.AddInt32(&fileHits, 1)
		http.ServeFile(w, r, filepath.Join(feedDir, strings.TrimPrefix(r.URL.Path, "/")))
	}))
	defer srv.Close()

	up := newTestUpdater(t, filepath.Join(root, "data"), srv.URL+"/manifest.json")

	const n = 10
	var wg sync.WaitGroup
	errs := make([]error, n)
	results := make([]*Result, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			res, err := up.Update(context.Background())
			errs[i], results[i] = err, res
		}(i)
	}
	wg.Wait()

	okCount, busyCount := 0, 0
	for _, err := range errs {
		switch {
		case err == nil:
			okCount++
		case errors.Is(err, ErrBusy):
			busyCount++
		default:
			t.Fatalf("非预期错误: %v", err)
		}
	}
	if okCount != 1 || busyCount != n-1 {
		t.Fatalf("成功 %d 次、忙 %d 次，期望 1 和 %d", okCount, busyCount, n-1)
	}
	if got := atomic.LoadInt32(&manifestHits); got != 1 {
		t.Fatalf("清单被请求 %d 次，期望 1 次", got)
	}
	if got := atomic.LoadInt32(&fileHits); got != 4 {
		t.Fatalf("负载文件被请求 %d 次，期望 4 次", got)
	}
	// The winner's result must be the installed version.
	for _, res := range results {
		if res != nil && res.Updated && res.Version != "2026.12.14-1" {
			t.Fatalf("成功者版本不对: %+v", res)
		}
	}
}

func TestRetryThenSucceed(t *testing.T) {
	var hits int32
	root := t.TempDir()
	feedDir := filepath.Join(root, "_feed")
	writeFeed(t, feedDir, "2026.12.14-1", fourKinds("v1"), "")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/manifest.json" {
			if atomic.AddInt32(&hits, 1) <= 2 {
				http.Error(w, "boom", http.StatusInternalServerError)
				return
			}
			http.ServeFile(w, r, filepath.Join(feedDir, "manifest.json"))
			return
		}
		http.ServeFile(w, r, filepath.Join(feedDir, strings.TrimPrefix(r.URL.Path, "/")))
	}))
	defer srv.Close()

	up, err := New(Options{
		Root:     filepath.Join(root, "data"),
		Manifest: srv.URL + "/manifest.json",
		Retries:  3,
		Backoff:  time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := up.Update(context.Background())
	if err != nil {
		t.Fatalf("重试后应成功: %v", err)
	}
	if res.Attempts != 3 {
		t.Fatalf("Attempts = %d，期望 3", res.Attempts)
	}
	if got := atomic.LoadInt32(&hits); got != 3 {
		t.Fatalf("清单请求 %d 次，期望 3", got)
	}
}

func TestSignatureEnforcedWhenKeyConfigured(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	feed := filepath.Join(root, "_feed")
	mp := writeFeed(t, feed, "2026.12.14-1", fourKinds("v1"), "")

	raw := []byte(readFile(t, mp))
	sig, err := subscribe.SignManifest(raw, priv)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	m["signature"] = sig
	signed, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	signedPath := filepath.Join(feed, "manifest.signed.json")
	if err := os.WriteFile(signedPath, signed, 0o644); err != nil {
		t.Fatal(err)
	}

	up, err := New(Options{
		Root:      filepath.Join(root, "data"),
		Manifest:  signedPath,
		PublicKey: pub,
		Retries:   1,
		Backoff:   time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := up.Update(context.Background()); err != nil {
		t.Fatalf("签名正确时应更新成功: %v", err)
	}

	// Unsigned manifest with a configured key must be rejected.
	up2, err := New(Options{
		Root:      filepath.Join(root, "data2"),
		Manifest:  mp,
		PublicKey: pub,
		Retries:   1,
		Backoff:   time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := up2.Update(context.Background()); !errors.Is(err, subscribe.ErrSignatureMissing) {
		t.Fatalf("期望 ErrSignatureMissing，得到 %v", err)
	}
}

func TestOrphanFilesRemoved(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, "data")

	v1 := []feedFile{
		{id: "rules-20-attack", url: "files/a.conf", kind: subscribe.KindRules, body: "v1-a\n"},
		{id: "semantic-legacy", url: "files/b.json", kind: subscribe.KindSemantic, body: "v1-b\n"},
	}
	mp1 := writeFeed(t, filepath.Join(root, "_f1"), "2026.12.14-1", v1, "")
	mustUpdate(t, newTestUpdater(t, data, mp1))

	v2 := []feedFile{
		{id: "rules-20-attack", url: "files/a.conf", kind: subscribe.KindRules, body: "v2-a\n"},
	}
	mp2 := writeFeed(t, filepath.Join(root, "_f2"), "2026.12.15-1", v2, "")
	mustUpdate(t, newTestUpdater(t, data, mp2))

	if _, err := os.Stat(filepath.Join(data, "current", "semantic-legacy")); !os.IsNotExist(err) {
		t.Fatalf("过期文件应被删除，stat 错误 = %v", err)
	}
	if got := readFile(t, filepath.Join(data, "current", "rules-20-attack")); got != "v2-a\n" {
		t.Fatalf("新内容不符: %q", got)
	}
}

func TestStatusDetectsTamper(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, "data")
	mp := writeFeed(t, filepath.Join(root, "_feed"), "2026.12.14-1", fourKinds("v1"), "")
	up := newTestUpdater(t, data, mp)
	mustUpdate(t, up)

	if err := os.WriteFile(filepath.Join(data, "current", "ip-lists"), []byte("tampered\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := up.Status()
	if err != nil {
		t.Fatal(err)
	}
	var bad string
	for _, f := range st.Files {
		if !f.OK {
			bad = f.ID
		}
	}
	if bad != "ip-lists" {
		t.Fatalf("被改动的文件应标记 OK=false，得到 %q", bad)
	}
}

func TestCheckReportsNewerVersion(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, "data")
	mp1 := writeFeed(t, filepath.Join(root, "_f1"), "2026.12.14-1", fourKinds("v1"), "")
	up := newTestUpdater(t, data, mp1)
	mustUpdate(t, up)

	res, err := up.Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if res.Updated || !res.UpToDate {
		t.Fatalf("同版本应报告无更新: %+v", res)
	}

	mp2 := writeFeed(t, filepath.Join(root, "_f2"), "2026.12.15-1", fourKinds("v2"), "")
	up2 := newTestUpdater(t, data, mp2)
	res, err = up2.Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !res.Updated || res.UpToDate {
		t.Fatalf("新版本应报告有更新: %+v", res)
	}
	if res.Version != "2026.12.15-1" || len(res.Files) != 4 {
		t.Fatalf("检查结果不对: %+v", res)
	}
}

func TestResolveRef(t *testing.T) {
	cases := []struct {
		base, ref, want string
	}{
		{"https://feed.example.com/dir/manifest.json", "files/a.conf", "https://feed.example.com/dir/files/a.conf"},
		{"https://feed.example.com/manifest.json", "https://other.example.org/x", "https://other.example.org/x"},
		{"file:///opt/feed/manifest.json", "files/a.conf", "file:///opt/feed/files/a.conf"},
		{"/opt/feed/manifest.json", "files/a.conf", "/opt/feed/files/a.conf"},
		{"/opt/feed/manifest.json", "/etc/fbiwaf/lists.txt", "/etc/fbiwaf/lists.txt"},
		{"http://127.0.0.1:9/m.json", "file:///tmp/x", "file:///tmp/x"},
	}
	for _, c := range cases {
		got, err := resolveRef(c.base, c.ref)
		if err != nil {
			t.Fatalf("resolveRef(%q,%q) 报错: %v", c.base, c.ref, err)
		}
		if got != c.want {
			t.Fatalf("resolveRef(%q,%q) = %q，期望 %q", c.base, c.ref, got, c.want)
		}
	}
}

func TestUpdateWithoutManifestIsRejected(t *testing.T) {
	up, err := New(Options{Root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := up.Update(context.Background()); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("期望 ErrNotConfigured，得到 %v", err)
	}
	if _, err := up.Check(context.Background()); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("Check 期望 ErrNotConfigured，得到 %v", err)
	}
}

func TestUpdateContextCancel(t *testing.T) {
	root := t.TempDir()
	mp := writeFeed(t, filepath.Join(root, "_feed"), "2026.12.14-1", fourKinds("v1"), "")
	up := newTestUpdater(t, filepath.Join(root, "data"), mp)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := up.Update(ctx); err == nil {
		t.Fatal("已取消的 ctx 应报错")
	}
	// A cancelled run must not leave the lock behind.
	if _, err := os.Stat(lockDir(filepath.Join(root, "data"))); !os.IsNotExist(err) {
		t.Fatalf("锁目录应被释放，stat 错误 = %v", err)
	}
}
