package update

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"fbiwaf/internal/subscribe"
)

// logSink collects the updater's log lines so a test can assert that every
// source produced exactly one result line. It is goroutine safe because the
// poller logs from its own goroutine.
type logSink struct {
	mu    sync.Mutex
	lines []string
}

func (l *logSink) add(format string, args ...any) {
	l.mu.Lock()
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
	l.mu.Unlock()
}

func (l *logSink) text() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "\n")
}

// count returns how many collected lines contain sub.
func (l *logSink) count(sub string) int {
	return strings.Count(l.text(), sub)
}

func (l *logSink) mustContain(t *testing.T, sub string) {
	t.Helper()
	if l.count(sub) == 0 {
		t.Fatalf("日志里没有 %q，实际日志：\n%s", sub, l.text())
	}
}

// serveFeed publishes a local feed directory over HTTP and returns its base URL.
func serveFeed(t *testing.T, dir string) string {
	t.Helper()
	srv := httptest.NewServer(http.FileServer(http.Dir(dir)))
	t.Cleanup(srv.Close)
	return srv.URL
}

// serveBroken returns a server whose manifest endpoint always fails.
func serveBroken(t *testing.T, status int) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "mirror down", status)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func newMultiUpdater(t *testing.T, root string, sources []Source, sink *logSink) *Updater {
	t.Helper()
	up, err := New(Options{
		Root:      root,
		Sources:   sources,
		AutoApply: true, // Existing multi-source polling tests exercise opt-in apply.
		Retries:   1,
		Backoff:   time.Millisecond,
		Logf:      sink.add,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return up
}

// TestMultiSourceSurvivesBrokenMirror is the disaster-recovery case: the
// primary mirror is down and the standby must still deliver the update. Before
// this change the loop broke on the first configured source and the standby was
// never contacted.
func TestMultiSourceSurvivesBrokenMirror(t *testing.T) {
	root := t.TempDir()
	goodDir := filepath.Join(root, "_good")
	writeFeed(t, goodDir, "2026.12.15-1", fourKinds("good"), "")
	good := serveFeed(t, goodDir)
	bad := serveBroken(t, http.StatusInternalServerError)

	sink := &logSink{}
	up := newMultiUpdater(t, root, []Source{
		{Name: "主源", URL: bad + "/manifest.json"},
		{Name: "灾备源", URL: good + "/manifest.json"},
	}, sink)

	res, err := up.Update(context.Background())
	if err != nil {
		t.Fatalf("坏源拖垮了好源：%v\n日志：\n%s", err, sink.text())
	}
	if res.Version != "2026.12.15-1" {
		t.Fatalf("安装版本 = %q，期望 2026.12.15-1", res.Version)
	}
	// Exactly one result line per source, and the bad one is not silent.
	if n := sink.count(`源 "主源" url=`); n != 1 {
		t.Fatalf("主源日志出现 %d 次，期望 1 次\n日志：\n%s", n, sink.text())
	}
	if n := sink.count(`源 "灾备源" url=`); n != 1 {
		t.Fatalf("灾备源日志出现 %d 次，期望 1 次\n日志：\n%s", n, sink.text())
	}
	sink.mustContain(t, `源 "主源" url=`)
	sink.mustContain(t, "结果=失败")
	sink.mustContain(t, `源 "灾备源" url=`)
	sink.mustContain(t, "结果=成功")
	sink.mustContain(t, "多源策略：遍历全部 2 个源")
}

// TestMultiSourcePicksHighestVersion proves the loop keeps going after the
// first success: source one is healthy but older, source two is newer, and the
// newer one must win.
func TestMultiSourcePicksHighestVersion(t *testing.T) {
	root := t.TempDir()
	oldDir := filepath.Join(root, "_old")
	newDir := filepath.Join(root, "_new")
	writeFeed(t, oldDir, "2026.12.14-9", fourKinds("old"), "")
	writeFeed(t, newDir, "2026.12.15-2", fourKinds("new"), "")
	oldSrv, newSrv := serveFeed(t, oldDir), serveFeed(t, newDir)

	sink := &logSink{}
	up := newMultiUpdater(t, root, []Source{
		{Name: "旧源", URL: oldSrv + "/manifest.json"},
		{Name: "新源", URL: newSrv + "/manifest.json"},
	}, sink)

	res, err := up.Update(context.Background())
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if res.Version != "2026.12.15-2" {
		t.Fatalf("安装版本 = %q，期望取最高版 2026.12.15-2（不允许第一个成功就停）", res.Version)
	}
	if sink.count("结果=成功") != 2 {
		t.Fatalf("两个源都应各有一条成功日志\n日志：\n%s", sink.text())
	}
	// The winning payload must be the newer one, not just its version string.
	if body := readFile(t, filepath.Join(root, "current", "rules-20-attack")); !strings.HasPrefix(body, "new-rules") {
		t.Fatalf("落到活目录的规则来自 %q，期望来自新源：\n%s", body, body)
	}
}

// TestMultiSourceAllFailKeepsInstalledVersion: when every mirror is down the
// call fails and the running version is untouched.
func TestMultiSourceAllFailKeepsInstalledVersion(t *testing.T) {
	root := t.TempDir()
	goodDir := filepath.Join(root, "_good")
	writeFeed(t, goodDir, "2026.12.15-1", fourKinds("v1"), "")
	good := serveFeed(t, goodDir)

	sink := &logSink{}
	up := newMultiUpdater(t, root, []Source{{Name: "唯一源", URL: good + "/manifest.json"}}, sink)
	if _, err := up.Update(context.Background()); err != nil {
		t.Fatalf("首次安装失败: %v", err)
	}

	allDown := newMultiUpdater(t, root, []Source{
		{Name: "甲", URL: serveBroken(t, http.StatusBadGateway) + "/manifest.json"},
		{Name: "乙", URL: serveBroken(t, http.StatusNotFound) + "/manifest.json"},
	}, sink)
	if _, err := allDown.Update(context.Background()); err == nil {
		t.Fatal("全部源都坏时应当整体报错")
	} else if !strings.Contains(err.Error(), "全部 2 个订阅源均失败") {
		t.Fatalf("错误信息没有说明全部源均失败: %v", err)
	}
	if st, err := allDown.Status(); err != nil {
		t.Fatalf("Status: %v", err)
	} else if st.Version != "2026.12.15-1" {
		t.Fatalf("全部源失败后版本被改动：%q", st.Version)
	}
}

// TestRunPollsAndApplies is the GATE POLL case: a live poller with a 2s
// interval must download, verify, apply and advance the version, then exit
// cleanly when the context is cancelled.
func TestRunPollsAndApplies(t *testing.T) {
	root := t.TempDir()
	feedDir := filepath.Join(root, "_feed")
	writeFeed(t, feedDir, "2026.12.15-7", fourKinds("poll"), "")
	srv := serveFeed(t, feedDir)

	sink := &logSink{}
	up := newMultiUpdater(t, root, []Source{{Name: "轮询源", URL: srv + "/manifest.json"}}, sink)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	const interval = 2 * time.Second
	go func() { done <- up.Run(ctx, interval) }()

	deadline := time.Now().Add(8 * time.Second)
	var got string
	for time.Now().Before(deadline) {
		st, err := up.Status()
		if err == nil && st.Version == "2026.12.15-7" {
			got = st.Version
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if got == "" {
		cancel()
		t.Fatalf("8 秒内没有完成自动更新\n日志：\n%s", sink.text())
	}

	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run 退出错误 = %v，期望 context.Canceled", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("取消后 Run 没有在 3 秒内退出（会留下僵尸 goroutine）")
	}

	sink.mustContain(t, "自动轮询启动")
	sink.mustContain(t, "轮询开始（第 1 轮")
	sink.mustContain(t, "下载开始")
	sink.mustContain(t, "校验通过")
	sink.mustContain(t, "更新完成 version=2026.12.15-7")
	sink.mustContain(t, "自动轮询退出")
}

// TestRunSurvivesBadPackage is GATE FAILSAFE at the poller level: a mirror that
// serves a feed with a wrong digest must leave the installed version alone, log
// the failure, and keep the process alive for the next round.
func TestRunSurvivesBadPackage(t *testing.T) {
	root := t.TempDir()
	goodDir := filepath.Join(root, "_good")
	writeFeed(t, goodDir, "2026.12.15-1", fourKinds("v1"), "")
	good := serveFeed(t, goodDir)

	sink := &logSink{}
	up := newMultiUpdater(t, root, []Source{{Name: "好源", URL: good + "/manifest.json"}}, sink)
	if _, err := up.Update(context.Background()); err != nil {
		t.Fatalf("首次安装失败: %v", err)
	}

	badDir := filepath.Join(root, "_bad")
	writeFeed(t, badDir, "2026.12.15-2", fourKinds("v2"), "rules-20-attack")
	bad := serveFeed(t, badDir)

	pollUp := newMultiUpdater(t, root, []Source{{Name: "坏包源", URL: bad + "/manifest.json"}}, sink)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- pollUp.Run(ctx, 200*time.Millisecond) }()

	// Two rounds must fail without touching the installed version.
	time.Sleep(700 * time.Millisecond)
	st, err := pollUp.Status()
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if st.Version != "2026.12.15-1" {
		t.Fatalf("坏包把版本改成了 %q，期望保持 2026.12.15-1", st.Version)
	}
	sink.mustContain(t, "摘要不符")
	if n := sink.count("轮询失败"); n < 2 {
		t.Fatalf("坏包后应继续下一轮并再次失败，失败轮数=%d\n日志：\n%s", n, sink.text())
	}

	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("坏包后 Run 没有按取消退出")
	}
}

// TestRunDisabledSaysSo: interval <= 0 is a deliberate "off", and it must be
// visible in the log instead of looking like a poller that silently does
// nothing.
func TestRunDisabledSaysSo(t *testing.T) {
	root := t.TempDir()
	feedDir := filepath.Join(root, "_feed")
	writeFeed(t, feedDir, "2026.12.15-1", fourKinds("v1"), "")
	srv := serveFeed(t, feedDir)

	sink := &logSink{}
	up := newMultiUpdater(t, root, []Source{{Name: "源", URL: srv + "/manifest.json"}}, sink)

	if err := up.Run(context.Background(), 0); err != nil {
		t.Fatalf("interval_sec=0 应当正常返回，得到 %v", err)
	}
	sink.mustContain(t, "自动轮询关闭")
	if st, err := up.Status(); err != nil {
		t.Fatalf("Status: %v", err)
	} else if st.Version != "" {
		t.Fatalf("关闭轮询后不该有任何版本落盘，得到 %q", st.Version)
	}
}

// TestBackoffFor pins the poll backoff curve so a dead feed is not hammered.
func TestBackoffFor(t *testing.T) {
	base := 2 * time.Second
	cases := []struct {
		fails int
		want  time.Duration
	}{
		{0, base},
		{1, 2 * time.Second},
		{2, 4 * time.Second},
		{3, 8 * time.Second},
		{100, maxPollBackoff},
	}
	for _, c := range cases {
		if got := backoffFor(base, c.fails); got != c.want {
			t.Fatalf("backoffFor(2s, %d) = %s，期望 %s", c.fails, got, c.want)
		}
	}
	if got := backoffFor(time.Hour, 5); got != maxPollBackoff {
		t.Fatalf("超过上限没有截断: %s", got)
	}
}

// TestSourcesFromManifestKeepsSingleSourceAPI guards the compatibility seam: a
// caller that only sets Manifest still gets exactly one source, so the existing
// single-source tests and the CLI path keep working.
func TestSourcesFromManifestKeepsSingleSourceAPI(t *testing.T) {
	up := newTestUpdater(t, t.TempDir(), "/tmp/feed/manifest.json")
	srcs := up.sources()
	if len(srcs) != 1 {
		t.Fatalf("单源配置得到 %d 个源，期望 1 个", len(srcs))
	}
	if srcs[0].URL != "/tmp/feed/manifest.json" {
		t.Fatalf("源地址 = %q", srcs[0].URL)
	}
	if got := srcs[0].displayName(); got != "/tmp/feed/manifest.json" {
		t.Fatalf("空名字应回落到地址，得到 %q", got)
	}
	if subscribe.CompareVersion("2026.12.15-2", "2026.12.15-10") >= 0 {
		t.Fatal("CompareVersion 未按数字序比较，选最高版会出错")
	}
}
