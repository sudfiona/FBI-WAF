package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"fbiwaf/internal/subscribe"
)

// ApplyCandidate installs the immutable payload captured by Stage. It performs
// no network or source-file reads: the configured source is only a local trust
// identity used to verify the staged manifest again.
func (u *Updater) ApplyCandidate(ctx context.Context, expectedDigest string) (*Result, error) {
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
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	st, err := loadState(u.opts.Root)
	if err != nil {
		return nil, err
	}
	record, err := u.loadCandidateRecord()
	if err != nil {
		return nil, candidateConflict(err)
	}
	if record == nil || record.Digest == "" || expectedDigest == "" || record.Digest != expectedDigest {
		return nil, ErrCandidateConflict
	}
	dir, err := u.validateCandidateDir(record.Directory)
	if err != nil {
		return nil, candidateConflict(err)
	}
	raw, err := readRegularBounded(filepath.Join(dir, "manifest.json"), maxManifestBytes)
	if err != nil || shaHex(raw) != record.ManifestSHA256 {
		return nil, candidateConflict(errors.New("staged manifest missing or changed"))
	}
	if err := u.verifyCandidateManifest(record, raw); err != nil {
		return nil, candidateConflict(err)
	}
	m, err := subscribe.ParseManifest(raw)
	if err != nil {
		return nil, candidateConflict(err)
	}
	if m.Version != record.Version || candidateDigest(raw, m, record.BaseVersion, record.BaseDigest, record.SourceURL, record.SourceKeySHA256) != record.Digest {
		return nil, ErrCandidateConflict
	}
	if !candidateFilesMatch(record.Files, m) {
		return nil, ErrCandidateConflict
	}
	baseDigest, err := stateDigest(st)
	if err != nil {
		return nil, err
	}
	if st.Version != record.BaseVersion || baseDigest != record.BaseDigest {
		return nil, ErrCandidateConflict
	}
	if err := u.verifyLiveState(st); err != nil {
		return nil, candidateConflict(err)
	}
	payload, err := u.preflightPayload(ctx, dir, m, st)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var gateErr *candidateGateError
		if errors.As(err, &gateErr) {
			return nil, err
		}
		return nil, candidateConflict(err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if st.Version == m.Version {
		if !sameInstalledContent(st, m, payload) {
			return nil, ErrCandidateConflict
		}
		res := &Result{Version: st.Version, Updated: false, UpToDate: true, Files: u.statusFiles(st), DurationMS: u.now().Sub(start).Milliseconds(), HotReload: "无变更"}
		if err := u.callOnApplied(res); err != nil {
			return res, err
		}
		return res, nil
	}
	vdir := versionDir(u.opts.Root, m.Version)
	if _, err := os.Lstat(vdir); err == nil {
		return nil, ErrCandidateConflict
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, candidateConflict(err)
	}
	staging := filepath.Join(tmpRoot(u.opts.Root), fmt.Sprintf("apply-%s-%s", m.Version, randomSuffix()))
	if err := os.MkdirAll(staging, 0o755); err != nil {
		return nil, err
	}
	defer removeAllQuiet(staging)
	if err := materializePayload(staging, m, payload); err != nil {
		return nil, candidateConflict(err)
	}
	if err := writeFileAtomic(filepath.Join(staging, "manifest.json"), raw, 0o644); err != nil {
		return nil, err
	}
	return u.commitCandidate(ctx, staging, m, st, payload, start, 0, 0, false)
}

func candidateConflict(err error) error {
	if err == nil {
		return ErrCandidateConflict
	}
	return fmt.Errorf("%w: %w", ErrCandidateConflict, err)
}

func (u *Updater) validateCandidateDir(directory string) (string, error) {
	root := filepath.Clean(u.opts.Root)
	base := filepath.Join(root, "candidates")
	if err := rejectSymlinkPath(root); err != nil {
		return "", err
	}
	if err := rejectSymlinkPath(base); err != nil {
		return "", err
	}
	dir, err := filepath.Abs(directory)
	if err != nil {
		return "", err
	}
	dir = filepath.Clean(dir)
	if filepath.Dir(dir) != base || filepath.Base(dir) == "." || filepath.Base(dir) == ".." {
		return "", errors.New("candidate directory escapes candidates root")
	}
	if err := rejectSymlinkPath(dir); err != nil {
		return "", err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return "", err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("candidate directory is not a regular directory")
	}
	return dir, nil
}

func rejectSymlinkPath(path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	vol := filepath.VolumeName(abs)
	rest := strings.TrimPrefix(abs, vol)
	cur := vol + string(os.PathSeparator)
	for _, part := range strings.Split(strings.Trim(rest, `\/`), string(os.PathSeparator)) {
		if part == "" {
			continue
		}
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink path component %q", cur)
		}
	}
	return nil
}

func readRegularBounded(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > limit {
		return nil, errors.New("manifest is not a bounded regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errors.New("manifest too large")
	}
	return b, nil
}

func (u *Updater) verifyCandidateManifest(c *candidateRecord, raw []byte) error {
	for _, src := range u.sources() {
		if src.URL != c.SourceURL {
			continue
		}
		fp := ""
		if src.PublicKey != nil {
			sum := sha256.Sum256(src.PublicKey)
			fp = hex.EncodeToString(sum[:])
		}
		if fp != c.SourceKeySHA256 {
			continue
		}
		if src.PublicKey != nil {
			return subscribe.VerifyManifest(raw, src.PublicKey)
		}
		return nil
	}
	return errors.New("candidate source or public key is no longer configured")
}

func candidateFilesMatch(files []FileStatus, m *subscribe.Manifest) bool {
	if len(files) != len(m.Items) {
		return false
	}
	got := append([]FileStatus(nil), files...)
	sort.Slice(got, func(i, j int) bool { return got[i].ID < got[j].ID })
	items := append([]subscribe.Item(nil), m.Items...)
	sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
	for i, it := range items {
		f := got[i]
		if f.ID != it.ID || f.Kind != it.Kind || f.SHA256 != it.SHA256 || f.Size != it.Size || !f.OK {
			return false
		}
	}
	return true
}

func (u *Updater) verifyLiveState(st *state) error {
	if st.Version == "" {
		if len(st.Files) > 0 {
			return errors.New("empty state contains installed files")
		}
		return nil
	}
	ids := make([]string, 0, len(st.Files))
	for id := range st.Files {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var total int64
	for _, id := range ids {
		rec := st.Files[id]
		if filepath.Base(id) != id || id == "" || id == "manifest.json" || rec.Size < 0 || rec.Size > maxCandidateSnapshotBytes-total {
			return errors.New("installed state exceeds safe payload bounds")
		}
		total += rec.Size
		if _, err := readVerifiedRegular(filepath.Join(u.activeDir(), id), rec.Size, rec.SHA256); err != nil {
			return fmt.Errorf("live file %q changed: %w", id, err)
		}
	}
	return nil
}

func sameInstalledContent(st *state, m *subscribe.Manifest, payload map[string][]byte) bool {
	if len(st.Files) != len(m.Items) {
		return false
	}
	for _, it := range m.Items {
		rec, ok := st.Files[it.ID]
		b, bok := payload[it.LocalName()]
		if !ok || !bok || rec.Kind != it.Kind || rec.SHA256 != it.SHA256 || rec.Size != it.Size || shaHex(b) != rec.SHA256 || int64(len(b)) != rec.Size {
			return false
		}
	}
	return true
}
