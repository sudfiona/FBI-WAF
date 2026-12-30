package update

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"time"

	"fbiwaf/internal/subscribe"
)

const maxCandidateMetadataBytes = 1 << 20

// candidate.json is a separate commit point for inactive downloads.
func (u *Updater) loadCandidate() (*Candidate, error) {
	record, err := u.loadCandidateRecord()
	if err != nil || record == nil {
		return nil, err
	}
	c := record.Candidate
	return &c, nil
}

func (u *Updater) loadCandidateRecord() (*candidateRecord, error) {
	b, err := readCandidateMetadata(filepath.Join(u.opts.Root, "candidate.json"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("读取候选状态: %w", err)
	}
	var candidate candidateRecord
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&candidate); err != nil {
		return nil, fmt.Errorf("解析候选状态: %w", err)
	}
	if dec.Decode(new(any)) != io.EOF {
		return nil, errors.New("解析候选状态: 存在尾随数据")
	}
	return &candidate, nil
}

func readCandidateMetadata(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("candidate metadata is not a regular file")
	}
	if info.Size() > maxCandidateMetadataBytes {
		return nil, fmt.Errorf("candidate metadata exceeds %d bytes", maxCandidateMetadataBytes)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxCandidateMetadataBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxCandidateMetadataBytes {
		return nil, fmt.Errorf("candidate metadata exceeds %d bytes", maxCandidateMetadataBytes)
	}
	return b, nil
}

func (u *Updater) saveCandidate(staging string, m *subscribe.Manifest, raw []byte, src Source, st *state) (*Candidate, error) {
	base := filepath.Join(u.opts.Root, "candidates")
	if err := os.MkdirAll(base, 0o755); err != nil {
		return nil, fmt.Errorf("创建候选目录: %w", err)
	}
	dest := filepath.Join(base, filepath.Base(staging))
	if err := os.Rename(staging, dest); err != nil {
		return nil, fmt.Errorf("固化候选目录: %w", err)
	}
	candidate := &Candidate{Version: m.Version, Directory: dest, StagedAt: u.now()}
	for _, it := range m.Items {
		candidate.Files = append(candidate.Files, FileStatus{ID: it.ID, Kind: it.Kind, SHA256: it.SHA256, Size: it.Size, OK: true})
	}
	keyFingerprint := ""
	if src.PublicKey != nil {
		sum := sha256.Sum256(src.PublicKey)
		keyFingerprint = hex.EncodeToString(sum[:])
	}
	baseDigest, err := stateDigest(st)
	if err != nil {
		removeAllQuiet(dest)
		return nil, err
	}
	candidate.Digest = candidateDigest(raw, m, st.Version, baseDigest, src.URL, keyFingerprint)
	record := candidateRecord{Candidate: *candidate, ManifestSHA256: shaHex(raw), BaseVersion: st.Version, BaseDigest: baseDigest, SourceURL: src.URL, SourceKeySHA256: keyFingerprint}
	b, err := json.MarshalIndent(record, "", "  ")
	if err == nil {
		err = writeFileAtomic(filepath.Join(u.opts.Root, "candidate.json"), append(b, 10), 0o644)
	}
	if err != nil {
		removeAllQuiet(dest)
		return nil, fmt.Errorf("保存候选状态: %w", err)
	}
	// Only paths discovered beneath our dedicated candidate directory are
	// pruned; never follow a directory supplied by persisted metadata.
	entries, err := os.ReadDir(base)
	if err == nil {
		for _, entry := range entries {
			if entry.IsDir() && entry.Name() != filepath.Base(dest) {
				if err := removeAllQuiet(filepath.Join(base, entry.Name())); err != nil {
					u.logf("清理旧候选失败: %v", err)
				}
			}
		}
	}
	u.logf("候选已暂存 version=%s directory=%s；未安装，等待显式应用", m.Version, dest)
	return candidate, nil
}

func shaHex(b []byte) string { sum := sha256.Sum256(b); return hex.EncodeToString(sum[:]) }

// digestWriter uses tagged, length-prefixed fields to avoid ambiguous encodings.
type digestWriter struct{ h hash.Hash }

func newDigestWriter(domain string) *digestWriter {
	h := sha256.New()
	w := &digestWriter{h: h}
	w.field("domain", []byte(domain))
	return w
}
func (w *digestWriter) field(tag string, b []byte) {
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(tag)))
	_, _ = w.h.Write(n[:])
	_, _ = w.h.Write([]byte(tag))
	binary.BigEndian.PutUint64(n[:], uint64(len(b)))
	_, _ = w.h.Write(n[:])
	_, _ = w.h.Write(b)
}
func (w *digestWriter) sum() string { return hex.EncodeToString(w.h.Sum(nil)) }

func candidateDigest(raw []byte, m *subscribe.Manifest, baseVersion, base, source, key string) string {
	w := newDigestWriter("fbiwaf-candidate-v1")
	w.field("manifest-raw", raw)
	w.field("base-version", []byte(baseVersion))
	w.field("base-digest", []byte(base))
	w.field("source-url", []byte(source))
	w.field("source-key-sha256", []byte(key))
	items := append([]subscribe.Item(nil), m.Items...)
	sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
	for _, it := range items {
		w.field("id", []byte(it.ID))
		w.field("name", []byte(it.LocalName()))
		w.field("kind", []byte(it.Kind))
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(it.Size))
		w.field("size", n[:])
		w.field("sha256", []byte(it.SHA256))
	}
	return w.sum()
}

func stateDigest(st *state) (string, error) {
	w := newDigestWriter("fbiwaf-state-v1")
	w.field("version", []byte(st.Version))
	w.field("previous-version", []byte(st.PreviousVersion))
	w.field("applied-at", []byte(st.AppliedAt.UTC().Format(time.RFC3339Nano)))
	for _, h := range st.History {
		w.field("history-version", []byte(h.Version))
		w.field("history-applied-at", []byte(h.AppliedAt.UTC().Format(time.RFC3339Nano)))
	}
	ids := make([]string, 0, len(st.Files))
	for id := range st.Files {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		r := st.Files[id]
		w.field("file-id", []byte(id))
		w.field("file-kind", []byte(r.Kind))
		w.field("file-hash", []byte(r.SHA256))
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(r.Size))
		w.field("file-size", n[:])
	}
	return w.sum(), nil
}
