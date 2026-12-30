package update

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

	"fbiwaf/internal/subscribe"
)

type candidateGateError struct{ err error }

func (e *candidateGateError) Error() string { return e.err.Error() }
func (e *candidateGateError) Unwrap() error { return e.err }

// validateCandidateBudget rejects a manifest whose detached callback snapshot
// would exceed the aggregate memory budget before allocating any payload bytes.
func validateCandidateBudget(m *subscribe.Manifest) error {
	var total int64
	for _, it := range m.Items {
		name := it.LocalName()
		if name == "" {
			return fmt.Errorf("subscription preflight: item %q 的文件名非法", it.ID)
		}
		if name == "manifest.json" {
			return fmt.Errorf("subscription preflight: item %q 使用保留文件名 manifest.json", it.ID)
		}
		if it.Size < 0 || it.Size > maxCandidateSnapshotBytes-total {
			return fmt.Errorf("subscription preflight: payload 总大小超过 %d 字节", maxCandidateSnapshotBytes)
		}
		total += it.Size
	}
	return nil
}

// preflightPayload reads the already downloaded, verified staging files once,
// builds detached callback bytes, then returns private bytes for installation.
// The callback receives a separate deep copy and therefore cannot mutate the
// bytes later consumed by installFrom.
func (u *Updater) preflightPayload(ctx context.Context, dir string, m *subscribe.Manifest, st *state) (map[string][]byte, error) {
	if err := validateCandidateBudget(m); err != nil {
		return nil, err
	}
	payload := make(map[string][]byte, len(m.Items))
	var files []CandidateFile
	if u.opts.ValidateCandidate != nil {
		files = make([]CandidateFile, 0, len(m.Items))
	}
	for _, it := range m.Items {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("subscription preflight: %w", err)
		}
		name := it.LocalName()
		b, err := readVerifiedRegular(filepath.Join(dir, name), it.Size, it.SHA256)
		if err != nil {
			return nil, fmt.Errorf("subscription preflight: candidate %q: %w", name, err)
		}
		payload[name] = b
		if u.opts.ValidateCandidate != nil {
			files = append(files, CandidateFile{ID: it.ID, Kind: it.Kind, Name: name, Data: append([]byte(nil), b...)})
		}
	}
	if u.opts.ValidateCandidate == nil {
		return payload, nil
	}
	snapshot := CandidateSnapshot{Version: m.Version, Files: files, RemovedNames: removedNames(st, m)}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("subscription preflight: %w", err)
	}
	if err := u.opts.ValidateCandidate(ctx, snapshot); err != nil {
		return nil, &candidateGateError{err: fmt.Errorf("subscription preflight: %w", err)}
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("subscription preflight: %w", err)
	}
	return payload, nil
}

// preflightCurrent validates the exact live bytes recorded by state. This keeps
// same-version Update from reloading an unvalidated or externally changed set.
func (u *Updater) preflightCurrent(ctx context.Context, st *state) (*CandidateSnapshot, error) {
	ids := make([]string, 0, len(st.Files))
	for id := range st.Files {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var total int64
	files := make([]CandidateFile, 0, len(ids))
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("subscription preflight: %w", err)
		}
		rec := st.Files[id]
		if filepath.Base(id) != id || id == "" || id == "manifest.json" {
			return nil, fmt.Errorf("subscription preflight: invalid live file name %q", id)
		}
		if rec.Size < 0 || rec.Size > maxCandidateSnapshotBytes-total {
			return nil, fmt.Errorf("subscription preflight: live payload 总大小超过 %d 字节", maxCandidateSnapshotBytes)
		}
		total += rec.Size
		b, err := readVerifiedRegular(filepath.Join(u.activeDir(), id), rec.Size, rec.SHA256)
		if err != nil {
			return nil, fmt.Errorf("subscription preflight: live file %q: %w", id, err)
		}
		files = append(files, CandidateFile{ID: id, Kind: rec.Kind, Name: id, Data: append([]byte(nil), b...)})
	}
	snapshot := &CandidateSnapshot{Version: st.Version, Files: files}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("subscription preflight: %w", err)
	}
	if err := u.opts.ValidateCandidate(ctx, *snapshot); err != nil {
		return nil, &candidateGateError{err: fmt.Errorf("subscription preflight: %w", err)}
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("subscription preflight: %w", err)
	}
	return snapshot, nil
}

func removedNames(st *state, m *subscribe.Manifest) []string {
	if st == nil {
		return nil
	}
	kept := make(map[string]struct{}, len(m.Items))
	for _, it := range m.Items {
		kept[it.ID] = struct{}{}
	}
	out := make([]string, 0)
	for id := range st.Files {
		if _, ok := kept[id]; !ok {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

func readVerifiedRegular(path string, want int64, wantSHA string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, errors.New("文件不是 regular non-symlink")
	}
	if info.Size() != want {
		return nil, fmt.Errorf("大小不符：清单声明 %d 字节，实际 %d", want, info.Size())
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, want+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) != want {
		return nil, fmt.Errorf("大小不符：清单声明 %d 字节，实际 %d", want, len(b))
	}
	sum := sha256.Sum256(b)
	got := hex.EncodeToString(sum[:])
	if got != wantSHA {
		return nil, fmt.Errorf("摘要不符：清单声明 %s，实际 %s", wantSHA, got)
	}
	return b, nil
}

// materializePayload replaces the staging payload with the same private bytes
// that installFrom will consume. This keeps Stage and the committed version
// snapshot identical to the preflight/install byte set before manifest.json is
// written and before either directory is promoted.
func materializePayload(dir string, m *subscribe.Manifest, payload map[string][]byte) error {
	for _, it := range m.Items {
		name := it.LocalName()
		b, ok := payload[name]
		if !ok {
			return fmt.Errorf("item %q 的预检数据缺失", it.ID)
		}
		if err := writeFileAtomic(filepath.Join(dir, name), b, 0o644); err != nil {
			return fmt.Errorf("写入 %s: %w", name, err)
		}
	}
	return nil
}
