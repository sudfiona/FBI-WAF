package probe

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const maxWatchPending = 4096

var ErrWatchPendingFull = errors.New("probe: watcher pending event limit exceeded")

type WatchConfig struct {
	// Roots are an explicit allowlist of existing absolute files/directories.
	Roots                      []string
	MaxFiles, MaxEntries       int
	MaxFileBytes, MaxScanBytes int64
	Interval                   time.Duration
}
type fileState struct {
	hash       string
	suspicious bool
	mode       os.FileMode
	critical   bool
}
type watchRoot struct {
	path      string
	file      *os.File
	directory bool
}
type Watcher struct {
	cfg         WatchConfig
	roots       []watchRoot
	previous    map[string]fileState
	pending     []Event
	initialized bool
	dropped     uint64
	report      func(Event) error
}

func NewWatcher(cfg WatchConfig) (*Watcher, error) {
	if len(cfg.Roots) == 0 || len(cfg.Roots) > 32 {
		return nil, errors.New("probe: 1-32 explicit watch roots required")
	}
	if cfg.MaxFiles == 0 {
		cfg.MaxFiles = 1024
	}
	if cfg.MaxFiles < 1 || cfg.MaxFiles > 10000 {
		return nil, errors.New("probe: max files must be 1-10000")
	}
	if cfg.MaxEntries == 0 {
		cfg.MaxEntries = 4096
	}
	if cfg.MaxEntries < cfg.MaxFiles || cfg.MaxEntries > 50000 {
		return nil, errors.New("probe: max entries must be max-files through 50000")
	}
	if cfg.MaxFileBytes == 0 {
		cfg.MaxFileBytes = 1 << 20
	}
	if cfg.MaxFileBytes < 1 || cfg.MaxFileBytes > 16<<20 {
		return nil, errors.New("probe: max file bytes must be 1-16777216")
	}
	if cfg.MaxScanBytes == 0 {
		cfg.MaxScanBytes = 32 << 20
	}
	if cfg.MaxScanBytes < cfg.MaxFileBytes || cfg.MaxScanBytes > 256<<20 {
		return nil, errors.New("probe: invalid scan byte budget")
	}
	if cfg.Interval == 0 {
		cfg.Interval = 10 * time.Second
	}
	if cfg.Interval < time.Second || cfg.Interval > time.Hour {
		return nil, errors.New("probe: interval must be 1s-1h")
	}
	w := &Watcher{cfg: cfg, previous: make(map[string]fileState)}
	for _, root := range cfg.Roots {
		if !filepath.IsAbs(root) || filepath.Clean(root) == filepath.VolumeName(root)+string(filepath.Separator) || filepath.Clean(root) != root || len(root) > 4096 {
			w.Close()
			return nil, errors.New("probe: roots must be clean absolute non-filesystem-root paths")
		}
		for _, other := range w.roots {
			if root == other.path || strings.HasPrefix(root, other.path+string(filepath.Separator)) || strings.HasPrefix(other.path, root+string(filepath.Separator)) {
				w.Close()
				return nil, errors.New("probe: duplicate/overlapping watch roots")
			}
		}
		f, e := openWatchRoot(root)
		if e != nil {
			w.Close()
			return nil, errors.New("probe: watch root unavailable, symlinked, or platform unsupported")
		}
		info, e := f.Stat()
		if e != nil || !(info.IsDir() || info.Mode().IsRegular()) {
			f.Close()
			w.Close()
			return nil, errors.New("probe: watch root must be a regular file or directory")
		}
		w.roots = append(w.roots, watchRoot{root, f, info.IsDir()})
	}
	return w, nil
}
func (w *Watcher) Close() {
	for _, r := range w.roots {
		r.file.Close()
	}
	w.roots = nil
}

// Scan establishes a baseline on the first pass; subsequent passes report
// created/modified/deleted regular files, including retries from a prior Run.
// Incomplete scans never replace baseline or fabricate deletion events. Without
// a Run sink, returning events transfers their ownership to the caller.
// The caller must serialize Scan/Run/Close/Dropped.
func (w *Watcher) Scan(ctx context.Context) ([]Event, error) {
	return w.scan(ctx, openWithin)
}

// scan keeps traversal/diff logic testable with fixture files on development
// platforms; production always supplies the Linux descriptor-relative opener.
func (w *Watcher) scan(ctx context.Context, open func(watchRoot, string, bool) (*os.File, error)) ([]Event, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	changes, scanErr := w.scanChanges(ctx, open)
	events := append(w.pending, changes...)
	w.pending = nil
	var reportErr error
	overflow := false
	retain := func(event Event) {
		if len(w.pending) < maxWatchPending {
			w.pending = append(w.pending, event)
		} else {
			w.dropped++
			overflow = true
		}
	}
	for i, event := range events {
		if err := ctx.Err(); err != nil {
			// Cancellation does not acknowledge events that were not attempted.
			for _, remaining := range events[i:] {
				retain(remaining)
			}
			reportErr = errors.Join(reportErr, err)
			break
		}
		if w.report != nil {
			if err := w.report(event); err != nil {
				if errors.Is(err, ErrEventExpired) {
					w.dropped++
					reportErr = errors.Join(reportErr, err)
					continue
				}
				// Keep the complete redacted event: IDs, occurrence time, and the
				// original evidence must survive later filesystem transitions.
				// Stop at the first rejection to bound sink pressure during outages.
				for _, remaining := range events[i:] {
					retain(remaining)
				}
				reportErr = errors.Join(reportErr, err)
				break
			}
		}
	}
	if overflow {
		reportErr = errors.Join(reportErr, ErrWatchPendingFull)
	}
	return events, errors.Join(scanErr, reportErr)
}

// Dropped counts expired events and events rejected by the bounded retry queue.
// Oldest non-expired unacknowledged events are retained on transient failures.
func (w *Watcher) Dropped() uint64 { return w.dropped }

func (w *Watcher) scanChanges(ctx context.Context, open func(watchRoot, string, bool) (*os.File, error)) ([]Event, error) {
	next := make(map[string]fileState)
	entries, files := 0, 0
	var bytesRead int64
	var scanDir func(watchRoot, string, int) error
	scanFile := func(r watchRoot, rel string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		files++
		if files > w.cfg.MaxFiles {
			return errors.New("probe: file count budget exceeded")
		}
		f, e := open(r, rel, false)
		if e != nil {
			if !r.directory && errors.Is(e, os.ErrNotExist) {
				return nil
			}
			return errors.New("probe: safe file open failed")
		}
		defer f.Close()
		info, e := f.Stat()
		if e != nil || !info.Mode().IsRegular() {
			return errors.New("probe: non-regular file encountered")
		}
		if info.Size() > w.cfg.MaxFileBytes {
			return errors.New("probe: file size budget exceeded")
		}
		budget := min(w.cfg.MaxFileBytes, w.cfg.MaxScanBytes-bytesRead)
		if budget < 0 {
			return errors.New("probe: scan byte budget exceeded")
		}
		data, e := io.ReadAll(io.LimitReader(f, budget+1))
		if e != nil {
			return errors.New("probe: file read failed")
		}
		bytesRead += int64(len(data))
		if int64(len(data)) > budget {
			return errors.New("probe: scan/file byte budget exceeded")
		}
		h := sha256.Sum256(data)
		key := fmt.Sprintf("root%d/%s", indexRoot(w.roots, r.path), filepath.ToSlash(rel))
		next[key] = fileState{hex.EncodeToString(h[:]), webshellPattern(data), info.Mode(), !r.directory}
		return nil
	}
	scanDir = func(r watchRoot, rel string, depth int) error {
		if depth > 32 {
			return errors.New("probe: directory depth limit exceeded")
		}
		if e := ctx.Err(); e != nil {
			return e
		}
		f, e := open(r, rel, true)
		if e != nil {
			return errors.New("probe: safe directory open failed")
		}
		defer f.Close()
		for {
			list, e := f.ReadDir(64)
			if e != nil && e != io.EOF {
				return errors.New("probe: directory read failed")
			}
			for _, entry := range list {
				entries++
				if entries > w.cfg.MaxEntries {
					return errors.New("probe: directory entry budget exceeded")
				}
				if entry.Type()&os.ModeSymlink != 0 {
					continue
				}
				child := filepath.Join(rel, entry.Name())
				if entry.IsDir() {
					if e := scanDir(r, child, depth+1); e != nil {
						return e
					}
				} else if entry.Type().IsRegular() {
					if e := scanFile(r, child); e != nil {
						return e
					}
				}
			}
			if e == io.EOF {
				return nil
			}
		}
	}
	for _, r := range w.roots {
		var e error
		if r.directory {
			e = scanDir(r, ".", 0)
		} else {
			e = scanFile(r, ".")
		}
		if e != nil {
			return nil, e
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	events := make([]Event, 0)
	if w.initialized {
		keys := make([]string, 0, len(next)+len(w.previous))
		for k := range next {
			keys = append(keys, k)
		}
		for k := range w.previous {
			if _, ok := next[k]; !ok {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		for _, key := range keys {
			old, had := w.previous[key]
			cur, has := next[key]
			typ := ""
			if !had {
				typ = "file_created"
			} else if !has {
				typ = "file_deleted"
			} else if old.hash != cur.hash || old.mode != cur.mode {
				typ = "file_modified"
			}
			if typ == "" {
				continue
			}
			risk := Medium
			rule := "integrity-change"
			if cur.critical || old.critical {
				risk = High
				rule = "allowlisted-file-change"
			}
			if cur.suspicious {
				risk = High
				rule = "webshell-literal-signature"
			}
			if !has {
				cur = old
			}
			events = append(events, Event{EventID: newTrace("hips-evt-"), TraceID: newTrace("hips-"), OccurredAt: time.Now().Unix(), Runtime: "linux-file-poll", RiskLevel: risk, EventType: typ, Path: "path-sha256:" + digest(key), Statement: "rule=" + rule + ";sha256=" + cur.hash, IsMirrorTraffic: true})
		}
	}
	// A complete scan advances observation independently of sink availability.
	// Retry ownership lives in pending, never in a rolled-back filesystem view.
	w.previous = next
	w.initialized = true
	return events, nil
}
func indexRoot(roots []watchRoot, path string) int {
	for i, r := range roots {
		if r.path == path {
			return i
		}
	}
	return 0
}
func webshellPattern(data []byte) bool {
	s := strings.ToLower(string(data))
	return strings.Contains(s, "<?php") && (strings.Contains(s, "eval(") || strings.Contains(s, "shell_exec(") || strings.Contains(s, "system($_") || strings.Contains(s, "assert($_")) || strings.Contains(s, "runtime.getruntime().exec(") || strings.Contains(s, "wscript.shell")
}

// Run polls only configured roots. onError should log an error class/counter,
// never file contents. Report failures are surfaced without blocking the scan.
func (w *Watcher) Run(ctx context.Context, report func(Event) error, onError func(error)) error {
	w.report = report
	defer func() { w.report = nil }()
	scan := func() {
		_, e := w.Scan(ctx)
		if e != nil {
			if onError != nil {
				onError(e)
			}
			return
		}
	}
	scan()
	ticker := time.NewTicker(w.cfg.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			scan()
		}
	}
}
