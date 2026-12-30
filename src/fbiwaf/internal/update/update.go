// Package update implements the online rule-update engine: fetch a signed
// subscription manifest, download every item into a staging directory, verify
// size and sha256, then flip the whole set into place atomically and keep the
// previous version for rollback.
//
// Invariants (each one is asserted by a test):
//
//  1. Only one update or rollback runs at a time. A second concurrent call
//     gets ErrBusy instead of queueing, so ten simultaneous invocations still
//     download the feed once.
//  2. Nothing is written into current/ until every item has been downloaded
//     and verified. A bad digest discards the whole staging directory and
//     leaves current/ byte-for-byte untouched.
//  3. Every file replacement is a rename, so the WAF never reads a partial
//     file.
//  4. state.json is written last; it is the commit point. A crash before that
//     write leaves the previous version installed and intact.
package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"fbiwaf/internal/subscribe"
)

// HotReloadNotice is what Result.HotReload reports. The files land in
// <root>/current/; the WAF reads them when the host program reloads, which the
// admin API already exposes as POST /api/reload. No restart is needed, but the
// reload call is required - this text says so explicitly instead of claiming a
// magically hot path.
const HotReloadNotice = "已落盘到 <root>/current；需调用 POST /api/reload（或通过 OnApplied 钩子）重新加载，进程不需要重启"

// Updater is the update engine. It is safe for concurrent use: the in-process
// mutex plus the on-disk lock directory serialize updates across goroutines and
// processes.
type Updater struct {
	opts Options

	mu   sync.Mutex
	now  func() time.Time
	logf func(string, ...any)
}

// New builds an Updater, filling in defaults and creating the data directory
// layout.
func New(opts Options) (*Updater, error) {
	if opts.Root == "" {
		return nil, fmt.Errorf("update: Root 不能为空")
	}
	abs, err := filepath.Abs(opts.Root)
	if err != nil {
		return nil, fmt.Errorf("update: 解析 Root: %w", err)
	}
	opts.Root = abs

	// The live directory defaults to <root>/current, but a host program can
	// point it at the rule directory it actually reads.
	if opts.RulesDir == "" {
		opts.RulesDir = currentDir(abs)
	} else {
		liveAbs, err := filepath.Abs(opts.RulesDir)
		if err != nil {
			return nil, fmt.Errorf("update: 解析 RulesDir: %w", err)
		}
		opts.RulesDir = liveAbs
	}

	if opts.Client == nil {
		opts.Client = &http.Client{Timeout: 60 * time.Second}
	}
	if opts.Retries <= 0 {
		opts.Retries = DefaultRetries
	}
	if opts.Backoff <= 0 {
		opts.Backoff = DefaultBackoff
	}
	if opts.MaxVersions <= 0 {
		opts.MaxVersions = DefaultMaxVersions
	}
	if opts.LockStale <= 0 {
		opts.LockStale = DefaultLockStale
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Logf == nil {
		opts.Logf = func(string, ...any) {}
	}

	u := &Updater{opts: opts, now: opts.Now, logf: opts.Logf}
	for _, dir := range []string{currentDir(abs), opts.RulesDir, versionsDir(abs), tmpRoot(abs)} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("update: 创建目录 %s: %w", dir, err)
		}
	}
	return u, nil
}

// Options returns a copy of the effective options.
func (u *Updater) Options() Options { return u.opts }

// activeDir is the directory the live files are written to and read from: the
// rules directory the host program points the engine at.
func (u *Updater) activeDir() string { return u.opts.RulesDir }

// Root returns the absolute data directory.
func (u *Updater) Root() string { return u.opts.Root }

// sources returns the channels to try, in configuration order. A caller that
// only set Manifest gets exactly one unnamed source, so the single-source API
// (and every test written against it) keeps working.
func (u *Updater) sources() []Source {
	if len(u.opts.Sources) > 0 {
		out := make([]Source, 0, len(u.opts.Sources))
		for _, s := range u.opts.Sources {
			if strings.TrimSpace(s.URL) != "" {
				out = append(out, s)
			}
		}
		return out
	}
	if strings.TrimSpace(u.opts.Manifest) == "" {
		return nil
	}
	return []Source{{URL: u.opts.Manifest, PublicKey: u.opts.PublicKey}}
}

// chosen is the source whose manifest won the multi-source walk.
type chosen struct {
	src      Source
	manifest *subscribe.Manifest
	raw      []byte
	attempts int
}

// pickManifest walks every configured source, writes one log line per source
// (name, address, result, duration) and returns the manifest carrying the
// highest version. Strategy, spelled out in the log line as well: try all
// sources; a failing source never blocks the others; only "every source failed"
// is an error; among the successes the highest version wins.
func (u *Updater) pickManifest(ctx context.Context) (*chosen, error) {
	srcs := u.sources()
	if len(srcs) == 0 {
		return nil, ErrNotConfigured
	}
	var (
		best  *chosen
		fails []error
	)
	for _, s := range srcs {
		start := u.now()
		m, raw, attempts, err := u.readManifestFrom(ctx, s.URL, s.PublicKey)
		took := u.now().Sub(start).Milliseconds()
		if err != nil {
			u.logf("源 %q url=%s 结果=失败 耗时=%dms 错误=%v", s.displayName(), s.URL, took, err)
			fails = append(fails, fmt.Errorf("%s: %w", s.displayName(), err))
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			continue
		}
		u.logf("源 %q url=%s 结果=成功 version=%s items=%d 耗时=%dms",
			s.displayName(), s.URL, m.Version, len(m.Items), took)
		if best == nil || subscribe.CompareVersion(m.Version, best.manifest.Version) > 0 {
			best = &chosen{src: s, manifest: m, raw: raw, attempts: attempts}
		}
	}
	if best == nil {
		// errors.Join keeps every source's cause reachable, so a caller can
		// still test errors.Is(err, ErrSignatureMissing) instead of only
		// being able to read a flattened string.
		return nil, fmt.Errorf("全部 %d 个订阅源均失败（策略：全部尝试，全部失败才整体报错）: %w",
			len(srcs), errors.Join(fails...))
	}
	u.logf("多源策略：遍历全部 %d 个源，选取版本号最高的清单（源=%q version=%s）",
		len(srcs), best.src.displayName(), best.manifest.Version)
	return best, nil
}

// Update performs one explicit full update cycle regardless of AutoApply.
func (u *Updater) Update(ctx context.Context) (*Result, error) {
	return u.update(ctx, true)
}

// Stage downloads and integrity-checks a candidate without installing files,
// switching installed state/history or calling OnApplied. Failures may still
// record LastCheck/LastError diagnostics in state.json. Stage does not approve
// the candidate for production. A later explicit Update revalidates the feed.
func (u *Updater) Stage(ctx context.Context) (*Result, error) {
	return u.update(ctx, false)
}

func (u *Updater) update(ctx context.Context, apply bool) (*Result, error) {
	if len(u.sources()) == 0 {
		return nil, ErrNotConfigured
	}
	if !u.mu.TryLock() {
		return nil, ErrBusy
	}
	defer u.mu.Unlock()

	release, err := acquireFileLock(u.opts.Root, u.opts.LockStale)
	if err != nil {
		return nil, err
	}
	defer release()

	start := u.now()
	st, err := loadState(u.opts.Root)
	if err != nil {
		return nil, err
	}

	pick, err := u.pickManifest(ctx)
	if err != nil {
		u.recordError(st, err)
		return nil, fmt.Errorf("获取清单失败: %w", err)
	}
	m, raw, attempts := pick.manifest, pick.raw, pick.attempts
	u.logf("采用源 %q 的清单 version=%s channel=%s items=%d",
		pick.src.displayName(), m.Version, m.Channel, len(m.Items))

	if st.Version == m.Version {
		missing := u.currentMismatch(st)
		if len(missing) == 0 {
			if apply && u.opts.ValidateCandidate != nil {
				if _, err := u.preflightCurrent(ctx, st); err != nil {
					u.logf("当前版本预检失败：%v", err)
					return nil, err
				}
			}
			if apply {
				st.LastCheck = u.now()
				st.LastError = ""
				if err := saveState(u.opts.Root, st); err != nil {
					return nil, err
				}
			}
			u.logf("已是最新版本 %s，无需下载", m.Version)
			res := &Result{
				Version:    st.Version,
				Updated:    false,
				UpToDate:   true,
				Files:      u.statusFiles(st),
				Attempts:   attempts,
				DurationMS: u.now().Sub(start).Milliseconds(),
				HotReload:  "无变更",
			}
			// 没有新下载也要让宿主重载一次：运维可能手工动过活文件，
			// 而“apply”这个动作的语义就是让线上按已装版本生效。
			if !apply {
				return res, nil
			}
			if err := u.callOnApplied(res); err != nil {
				u.recordError(st, err)
				return res, err
			}
			return res, nil
		}
		u.logf("版本号相同但 local 文件缺失或损坏（%v），按新版本重新落盘", missing)
	}

	staging := filepath.Join(tmpRoot(u.opts.Root), fmt.Sprintf("%s-%s", m.Version, randomSuffix()))
	if err := os.MkdirAll(staging, 0o755); err != nil {
		return nil, fmt.Errorf("创建暂存目录: %w", err)
	}
	defer removeAllQuiet(staging)
	if u.opts.ValidateCandidate != nil {
		if err := validateCandidateBudget(m); err != nil {
			u.logf("候选预检拒绝：%v", err)
			return nil, err
		}
	}

	downloads := 0
	for _, it := range m.Items {
		name := it.LocalName()
		if name == "" {
			return nil, fmt.Errorf("item %q 的文件名非法", it.ID)
		}
		src, err := resolveRef(pick.src.URL, it.URL)
		if err != nil {
			u.recordError(st, err)
			return nil, err
		}
		u.logf("解析后的最终地址: %s (id=%s kind=%s)", src, it.ID, it.Kind)
		u.logf("下载开始: id=%s", it.ID)

		dest := filepath.Join(staging, name)
		var got int64
		_, derr := withRetry(ctx, u.opts.Retries, u.opts.Backoff, func(ctx context.Context) error {
			n, err := u.fetchToFile(ctx, src, dest, it.Size, it.SHA256)
			if err == nil {
				got = n
			}
			return err
		})
		if derr != nil {
			u.recordError(st, derr)
			return nil, fmt.Errorf("下载 %s 失败: %w", it.ID, derr)
		}
		downloads++
		u.logf("校验通过 %s bytes=%d sha256=%s", it.ID, got, it.SHA256)
	}

	var payload map[string][]byte
	if u.opts.ValidateCandidate != nil {
		var err error
		payload, err = u.preflightPayload(ctx, staging, m, st)
		if err != nil {
			u.logf("候选预检失败：%v", err)
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := materializePayload(staging, m, payload); err != nil {
			u.logf("候选预检快照写回失败：%v", err)
			return nil, fmt.Errorf("subscription preflight: 固化候选字节失败: %w", err)
		}
	}

	if err := writeFileAtomic(filepath.Join(staging, "manifest.json"), raw, 0o644); err != nil {
		return nil, fmt.Errorf("写入版本快照清单: %w", err)
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !apply {
		candidate, err := u.saveCandidate(staging, m, raw, pick.src, st)
		if err != nil {
			return nil, err
		}
		return &Result{
			Version: st.Version, Files: u.statusFiles(st), Candidate: candidate,
			Attempts: attempts, Downloads: downloads, DurationMS: u.now().Sub(start).Milliseconds(),
			HotReload: "候选已校验并暂存，未安装；需要显式应用",
		}, nil
	}

	return u.commitCandidate(ctx, staging, m, st, payload, start, attempts, downloads, true)
}

func (u *Updater) commitCandidate(ctx context.Context, sourceDir string, m *subscribe.Manifest, st *state, payload map[string][]byte, start time.Time, attempts, downloads int, allowOverwrite bool) (*Result, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	vdir := versionDir(u.opts.Root, m.Version)
	if !allowOverwrite {
		if _, err := os.Lstat(vdir); err == nil {
			return nil, ErrCandidateConflict
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	} else if err := removeAllQuiet(vdir); err != nil {
		return nil, fmt.Errorf("清理同名旧版本目录: %w", err)
	}
	if err := os.MkdirAll(versionsDir(u.opts.Root), 0o755); err != nil {
		return nil, err
	}
	if err := os.Rename(sourceDir, vdir); err != nil {
		return nil, fmt.Errorf("固化版本目录: %w", err)
	}
	u.logf("版本已固化: %s", vdir)
	files, err := u.installFrom(vdir, m, st, payload)
	if err != nil {
		u.restoreBestEffort(st)
		if allowOverwrite {
			u.recordError(st, err)
		}
		return nil, err
	}
	newSt := &state{Version: m.Version, PreviousVersion: st.Version, AppliedAt: u.now(), History: append([]historyEntry(nil), st.History...), Files: map[string]record{}, LastCheck: u.now()}
	for id, rec := range files {
		newSt.Files[id] = rec
	}
	newSt.appendHistory(m.Version, newSt.AppliedAt, u.opts.MaxVersions+1)
	if err := saveState(u.opts.Root, newSt); err != nil {
		u.restoreBestEffort(st)
		return nil, fmt.Errorf("写入 state.json: %w", err)
	}
	if err := u.pruneVersions(newSt); err != nil {
		u.logf("清理旧版本目录失败（不影响本次更新）: %v", err)
	}
	res := &Result{Version: m.Version, Previous: st.Version, Updated: true, Files: u.statusFiles(newSt), Attempts: attempts, Downloads: downloads, DurationMS: u.now().Sub(start).Milliseconds(), HotReload: HotReloadNotice}
	if allowOverwrite {
		u.logf("更新完成 version=%s previous=%s files=%d 耗时=%dms", res.Version, res.Previous, len(res.Files), res.DurationMS)
	}
	if err := u.callOnApplied(res); err != nil {
		u.recordError(newSt, err)
		return res, err
	}
	return res, nil
}

// Rollback restores the version that was installed before the current one.
func (u *Updater) Rollback(ctx context.Context) (*Result, error) {
	if !u.mu.TryLock() {
		return nil, ErrBusy
	}
	defer u.mu.Unlock()

	release, err := acquireFileLock(u.opts.Root, u.opts.LockStale)
	if err != nil {
		return nil, err
	}
	defer release()

	start := u.now()
	st, err := loadState(u.opts.Root)
	if err != nil {
		return nil, err
	}
	prev, ok := st.previousOf()
	if !ok || prev == "" {
		return nil, ErrNoRollback
	}

	vdir := versionDir(u.opts.Root, prev)
	prevManifest, err := u.loadVersionManifest(prev)
	if err != nil {
		return nil, fmt.Errorf("回滚到 %s 失败: %w", prev, err)
	}

	// Verify the snapshot before touching current/.
	for _, it := range prevManifest.Items {
		path := filepath.Join(vdir, it.LocalName())
		sum, size, err := hashFile(path)
		if err != nil {
			return nil, fmt.Errorf("回滚校验 %s: %w", it.ID, err)
		}
		if size != it.Size || sum != it.SHA256 {
			return nil, fmt.Errorf("回滚校验 %s 失败：快照已损坏（size=%d/%d sha256=%s/%s）", it.ID, size, it.Size, sum, it.SHA256)
		}
	}
	var payload map[string][]byte
	if u.opts.ValidateCandidate != nil {
		payload, err = u.preflightPayload(ctx, vdir, prevManifest, st)
		if err != nil {
			u.logf("回滚候选预检失败：%v", err)
			return nil, err
		}
	}

	files, err := u.installFrom(vdir, prevManifest, st, payload)
	if err != nil {
		u.restoreBestEffort(st)
		u.recordError(st, err)
		return nil, err
	}

	newSt := &state{
		Version: prev,
		// Informational: where this rollback came from. Rollback targets are
		// derived from History alone (see state.previousOf), so recording this
		// cannot be mistaken for "the next rollback target".
		PreviousVersion: st.Version,
		AppliedAt:       u.now(),
		History:         truncateHistory(st.History, prev),
		Files:           map[string]record{},
		LastCheck:       u.now(),
	}
	for id, rec := range files {
		newSt.Files[id] = rec
	}

	if err := saveState(u.opts.Root, newSt); err != nil {
		u.restoreBestEffort(st)
		return nil, fmt.Errorf("写入 state.json: %w", err)
	}

	res := &Result{
		Version:    prev,
		Previous:   st.Version,
		Updated:    true,
		Files:      u.statusFiles(newSt),
		DurationMS: u.now().Sub(start).Milliseconds(),
		HotReload:  HotReloadNotice,
	}
	u.logf("已回滚 %s -> %s", st.Version, prev)
	if err := u.callOnApplied(res); err != nil {
		u.recordError(newSt, err)
		return res, err
	}
	return res, nil
}

// Check fetches and validates the manifest without downloading payloads. It
// reports whether a newer version is available. It takes no update lock, so it
// can run while a slow update is in flight.
func (u *Updater) Check(ctx context.Context) (*Result, error) {
	if len(u.sources()) == 0 {
		return nil, ErrNotConfigured
	}
	pick, err := u.pickManifest(ctx)
	if err != nil {
		return nil, fmt.Errorf("检查更新失败: %w", err)
	}
	m, attempts := pick.manifest, pick.attempts
	st, err := loadState(u.opts.Root)
	if err != nil {
		return nil, err
	}
	res := &Result{
		Version:  m.Version,
		Previous: st.Version,
		Attempts: attempts,
		Updated:  st.Version != m.Version,
	}
	res.UpToDate = !res.Updated
	for _, it := range m.Items {
		res.Files = append(res.Files, FileStatus{ID: it.ID, Kind: it.Kind, SHA256: it.SHA256, Size: it.Size})
	}
	return res, nil
}

// Status reads the installed state without taking the update lock.
func (u *Updater) Status() (*Status, error) {
	st, err := loadState(u.opts.Root)
	if err != nil {
		return nil, err
	}
	out := &Status{
		Root:            u.opts.Root,
		RulesDir:        u.activeDir(),
		Manifest:        u.opts.Manifest,
		Version:         st.Version,
		PreviousVersion: st.PreviousVersion,
		AppliedAt:       st.AppliedAt,
		Files:           u.statusFiles(st),
		LastCheck:       st.LastCheck,
		LastError:       st.LastError,
		Signed:          u.opts.PublicKey != nil,
	}
	for _, h := range st.History {
		out.History = append(out.History, VersionEntry(h))
	}
	out.Candidate, err = u.loadCandidate()
	if err != nil {
		return nil, err
	}
	if prev, ok := st.previousOf(); ok {
		out.PreviousVersion = prev
	}
	// Busy mirrors TryLock: a successful TryLock means nothing is running.
	if u.mu.TryLock() {
		u.mu.Unlock()
		out.Busy = false
	} else {
		out.Busy = true
	}
	return out, nil
}

// Run polls the feed until ctx is cancelled. Errors are logged, not fatal: a
// transient feed outage must not kill a long-running WAF. AutoApply=false
// (the default) stages verified candidates only; true retains automatic apply.
//
// interval <= 0 disables polling and says so in the log instead of silently
// doing nothing, because "configured but quietly inactive" is indistinguishable
// from working. Consecutive failures back off exponentially (interval, 2x,
// 4x ... up to maxPollBackoff) so a dead feed is not hammered, and one clean
// success resets the backoff.
func (u *Updater) Run(ctx context.Context, interval time.Duration) error {
	if interval <= 0 {
		u.logf("自动轮询关闭：interval_sec=%s（<=0 视为关闭，不启动后台拉取）", interval)
		return nil
	}
	if len(u.sources()) == 0 {
		return ErrNotConfigured
	}
	u.logf("自动轮询启动 interval=%s 源数=%d auto_apply=%v", interval, len(u.sources()), u.opts.AutoApply)
	timer := time.NewTimer(0)
	defer timer.Stop()
	round, fails := 0, 0
	for {
		select {
		case <-ctx.Done():
			u.logf("自动轮询退出（已取消）")
			return ctx.Err()
		case <-timer.C:
		}
		round++
		start := u.now()
		u.logf("轮询开始（第 %d 轮，interval=%s）", round, interval)
		var res *Result
		var err error
		if u.opts.AutoApply {
			res, err = u.Update(ctx)
		} else {
			res, err = u.Stage(ctx)
		}
		wait := interval
		switch {
		case ctx.Err() != nil:
			u.logf("自动轮询退出（更新中途取消）")
			return ctx.Err()
		case err == nil:
			fails = 0
			u.logf("轮询完成 version=%s updated=%v 当前版本=%s 耗时=%dms",
				res.Version, res.Updated, res.Version, u.now().Sub(start).Milliseconds())
		case err == ErrBusy:
			u.logf("轮询跳过：已有更新在进行中")
		default:
			fails++
			wait = backoffFor(interval, fails)
			u.logf("轮询失败（第 %d 轮，连续 %d 次）: %v；%s 后重试", round, fails, err, wait)
		}
		timer.Reset(wait)
	}
}

// backoffFor is the poll backoff curve: interval, 2x, 4x, ... capped at
// maxPollBackoff.
func backoffFor(interval time.Duration, fails int) time.Duration {
	if fails < 1 || interval <= 0 {
		return interval
	}
	d := interval
	for i := 1; i < fails; i++ {
		if d >= maxPollBackoff {
			break
		}
		d *= 2
	}
	if d > maxPollBackoff {
		d = maxPollBackoff
	}
	return d
}

// installFrom copies every item of m from vdir into current/, then removes
// files that the previous state had but the new manifest does not. It returns
// the new file records.
func (u *Updater) installFrom(vdir string, m *subscribe.Manifest, st *state, payload map[string][]byte) (map[string]record, error) {
	cur := u.activeDir()
	if err := os.MkdirAll(cur, 0o755); err != nil {
		return nil, fmt.Errorf("创建 current: %w", err)
	}
	files := make(map[string]record, len(m.Items))
	for _, it := range m.Items {
		name := it.LocalName()
		if name == "" {
			return nil, fmt.Errorf("item %q 的文件名非法", it.ID)
		}
		dst := filepath.Join(cur, name)
		var err error
		if payload != nil {
			b, ok := payload[name]
			if !ok {
				return nil, fmt.Errorf("item %q 的预检数据缺失", it.ID)
			}
			err = writeFileAtomic(dst, b, 0o644)
		} else {
			err = copyFile(dst, filepath.Join(vdir, name))
		}
		if err != nil {
			return nil, fmt.Errorf("替换 %s: %w", it.ID, err)
		}
		files[it.ID] = record{Kind: it.Kind, SHA256: it.SHA256, Size: it.Size}
	}
	// Drop files that belonged to the old version only.
	for id := range st.Files {
		if _, kept := files[id]; kept {
			continue
		}
		path := filepath.Join(cur, id)
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return nil, fmt.Errorf("删除过期文件 %s: %w", id, err)
		}
		u.logf("已删除过期文件 %s", id)
	}
	return files, nil
}

// loadVersionManifest reads the manifest snapshot stored with a version.
func (u *Updater) loadVersionManifest(version string) (*subscribe.Manifest, error) {
	b, err := os.ReadFile(versionManifestPath(u.opts.Root, version))
	if err != nil {
		return nil, fmt.Errorf("读取版本清单 %s: %w", version, err)
	}
	return subscribe.ParseManifest(b)
}

// restoreBestEffort re-installs the files of st (the last known good version)
// from its snapshot. Failures are logged: there is nothing better to do at that
// point, and the snapshot itself stays intact for a manual rollback.
func (u *Updater) restoreBestEffort(st *state) {
	if st == nil || st.Version == "" || len(st.Files) == 0 {
		return
	}
	vdir := versionDir(u.opts.Root, st.Version)
	cur := u.activeDir()
	restored := 0
	for id, rec := range st.Files {
		src := filepath.Join(vdir, id)
		if err := copyFile(filepath.Join(cur, id), src); err != nil {
			u.logf("恢复 %s 失败: %v", id, err)
			continue
		}
		if sum, size, err := hashFile(filepath.Join(cur, id)); err != nil || sum != rec.SHA256 || size != rec.Size {
			u.logf("恢复 %s 后校验不一致", id)
			continue
		}
		restored++
	}
	u.logf("已尽力恢复上一版本 %s（%d/%d 个文件）", st.Version, restored, len(st.Files))
}

// recordError stamps the failure into state.json so the admin UI can show it.
func (u *Updater) recordError(st *state, err error) {
	if st == nil {
		st, _ = loadState(u.opts.Root)
	}
	if st == nil {
		return
	}
	st.LastCheck = u.now()
	st.LastError = err.Error()
	if serr := saveState(u.opts.Root, st); serr != nil {
		u.logf("写入失败状态失败: %v", serr)
	}
}

// currentMismatch lists ids whose file in current/ is missing or does not match
// its recorded digest.
func (u *Updater) currentMismatch(st *state) []string {
	var bad []string
	cur := u.activeDir()
	ids := make([]string, 0, len(st.Files))
	for id := range st.Files {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		rec := st.Files[id]
		sum, size, err := hashFile(filepath.Join(cur, id))
		if err != nil || size != rec.Size || sum != rec.SHA256 {
			bad = append(bad, id)
		}
	}
	return bad
}

// statusFiles renders state.Files as a sorted slice, re-checking current/ so the
// caller learns about external tampering.
func (u *Updater) statusFiles(st *state) []FileStatus {
	out := make([]FileStatus, 0, len(st.Files))
	ids := make([]string, 0, len(st.Files))
	for id := range st.Files {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	cur := u.activeDir()
	for _, id := range ids {
		rec := st.Files[id]
		sum, size, err := hashFile(filepath.Join(cur, id))
		out = append(out, FileStatus{
			ID:     id,
			Kind:   rec.Kind,
			SHA256: rec.SHA256,
			Size:   rec.Size,
			OK:     err == nil && sum == rec.SHA256 && size == rec.Size,
		})
	}
	return out
}

// pruneVersions keeps the installed version, the one a rollback would restore,
// and at most MaxVersions snapshots in total.
func (u *Updater) pruneVersions(st *state) error {
	keep := map[string]bool{}
	if st.Version != "" {
		keep[st.Version] = true
	}
	if prev, ok := st.previousOf(); ok && prev != "" {
		keep[prev] = true
	}
	entries, err := os.ReadDir(versionsDir(u.opts.Root))
	if err != nil {
		return err
	}
	// Newest first, so the cap drops the oldest snapshots.
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() > entries[j].Name() })
	kept := len(keep)
	for _, e := range entries {
		if !e.IsDir() || keep[e.Name()] {
			continue
		}
		if kept >= u.opts.MaxVersions {
			if err := os.RemoveAll(filepath.Join(versionsDir(u.opts.Root), e.Name())); err != nil {
				u.logf("删除旧版本 %s 失败: %v", e.Name(), err)
				continue
			}
			u.logf("已清理旧版本 %s", e.Name())
			continue
		}
		kept++
	}
	return nil
}

// callOnApplied runs after the disk/state commit. A callback failure cannot undo
// that commit (or any partial host-side work); retain the result's disk status
// and report the reload failure separately so the caller can retry the reload.
func (u *Updater) callOnApplied(res *Result) error {
	if u.opts.OnApplied == nil {
		return nil
	}
	if err := u.opts.OnApplied(*res); err != nil {
		res.HotReload = "文件已落盘，OnApplied 回调失败，热更未完成；磁盘版本未撤销，需重试重新加载"
		err = fmt.Errorf("OnApplied 回调失败（文件已落盘，热更未完成，磁盘版本未撤销）: %w", err)
		u.logf("%v", err)
		return err
	}
	res.HotReload = "文件已落盘，OnApplied 回调成功，已加载"
	return nil
}

// truncateHistory drops history entries newer than version, keeping that entry
// itself. Rolling back to v means v is now the head of the chain.
func truncateHistory(h []historyEntry, version string) []historyEntry {
	idx := lastIndexVersion(h, version)
	if idx < 0 {
		return []historyEntry{{Version: version}}
	}
	out := make([]historyEntry, idx+1)
	copy(out, h[:idx+1])
	return out
}

func lastIndexVersion(h []historyEntry, version string) int {
	for i := len(h) - 1; i >= 0; i-- {
		if h[i].Version == version {
			return i
		}
	}
	return -1
}

// hashFile returns the sha256 hex digest and byte size of path.
func hashFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", n, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}
