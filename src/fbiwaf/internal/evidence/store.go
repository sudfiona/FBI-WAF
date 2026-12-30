package evidence

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type diskFile interface {
	io.ReaderAt
	Write([]byte) (int, error)
	Sync() error
	Stat() (os.FileInfo, error)
	Close() error
}

type indexEntry struct {
	trace  string
	offset int64
}

var openPaths sync.Map

// Store serializes durable writes. Queries validate a committed prefix snapshot
// through ReaderAt without holding the write mutex; only one query runs at once.
// One process/Store owns a file at a time; advisory OS locks additionally prevent
// other cooperating processes from opening it. Storage must honor append and fsync.
type Store struct {
	mu        sync.Mutex
	queryMu   sync.Mutex
	closeMu   sync.Mutex
	readers   sync.WaitGroup
	file      diskFile
	path      string
	options   Options
	sequence  uint64
	size      int64
	lastHash  string
	index     []indexEntry
	nextIndex int
	closed    bool
	failure   error
	full      bool
}

// Open verifies every existing byte before allowing append. A damaged tail is an
// error, never repaired or overwritten. Parent directories must already exist.
func Open(path string, options Options) (*Store, error) {
	o, err := normalizeOptions(options)
	if err != nil {
		return nil, err
	}
	path, err = filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	key := pathKey(path)
	if _, loaded := openPaths.LoadOrStore(key, struct{}{}); loaded {
		return nil, ErrLocked
	}
	ok := false
	defer func() {
		if !ok {
			openPaths.Delete(key)
		}
	}()
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0600)
	if err != nil {
		return nil, err
	}
	defer func() {
		if !ok {
			_ = f.Close()
		}
	}()
	if err = lockFile(f); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrLocked, err)
	}
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("evidence: not a regular file")
	}
	if info.Size() > o.MaxFileBytes {
		return nil, ErrFull
	}
	s := &Store{file: f, path: key, options: o, lastHash: genesis}
	seq, hash, size, err := s.scan(func(e Entry, offset int64) { s.addIndex(e.Record.TraceID, offset) })
	if err != nil {
		return nil, err
	}
	s.sequence, s.lastHash, s.size = seq, hash, size
	s.full = size >= o.MaxFileBytes
	ok = true
	return s, nil
}

// Append returns a receipt ONLY after all bytes have been written and fsync has
// succeeded. A write/sync failure has ambiguous durability: this Store refuses
// further operations until reopened and verified. The caller must reconcile the
// trace/event ID on restart before retrying. It never truncates failed writes.
func (s *Store) Append(r Record) (Entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ready(); err != nil {
		return Entry{}, err
	}
	if err := validate(r); err != nil {
		return Entry{}, err
	}
	if s.sequence == ^uint64(0) || r.CorrectionOf > s.sequence || (r.CorrectionOf != 0 && r.EventType != "CORRECTION") {
		return Entry{}, ErrInvalidRecord
	}
	e := Entry{Version: 1, Sequence: s.sequence + 1, Time: time.Now().UTC(), PrevHash: s.lastHash, Record: r}
	hash, err := entryHash(e)
	if err != nil {
		return Entry{}, err
	}
	e.Hash = hash
	b, err := json.Marshal(e)
	if err != nil {
		return Entry{}, err
	}
	b = append(b, 10)
	if len(b) > s.options.MaxRecordBytes {
		return Entry{}, ErrRecordTooLarge
	}
	if int64(len(b)) > s.options.MaxFileBytes-s.size {
		s.full = true
		return Entry{}, ErrFull
	}
	info, err := s.file.Stat()
	if err != nil {
		return Entry{}, s.fail(err)
	}
	if info.Size() != s.size {
		return Entry{}, s.fail(ErrCorrupt)
	}
	n, err := s.file.Write(b)
	if err != nil {
		return Entry{}, s.fail(err)
	}
	if n != len(b) {
		return Entry{}, s.fail(io.ErrShortWrite)
	}
	if err = s.file.Sync(); err != nil {
		return Entry{}, s.fail(err)
	}
	s.addIndex(r.TraceID, s.size)
	s.sequence, s.lastHash = e.Sequence, e.Hash
	s.size += int64(len(b))
	s.full = s.size >= s.options.MaxFileBytes
	// Receipt has no alias to producer-owned maps/slices.
	var receipt Entry
	_ = json.Unmarshal(b, &receipt)
	return receipt, nil
}

// Lookup returns events in sequence order as of its committed-head snapshot.
// Every lookup validates the entire prefix, outside the write mutex. A concurrent
// append is intentionally excluded. More than MaxLookupEntries matches returns
// ErrQueryLimit, never partial evidence. Concurrent queries return ErrBusy.
// The caller must enforce tenant/site authorization before exposing these records.
func (s *Store) Lookup(traceID string) ([]Entry, error) {
	if traceID == "" || !identifier(traceID) {
		return nil, ErrInvalidRecord
	}
	snapshot, err := s.beginRead()
	if err != nil {
		return nil, err
	}
	defer s.endRead()
	var found []Entry
	overflow := false
	err = s.verifySnapshot(snapshot, func(e Entry, _ int64) {
		if e.Record.TraceID == traceID {
			if len(found) < s.options.MaxLookupEntries {
				found = append(found, e)
			} else {
				overflow = true
			}
		}
	})
	if err != nil {
		return nil, err
	}
	if overflow {
		return nil, ErrQueryLimit
	}
	if len(found) == 0 {
		return nil, ErrNotFound
	}
	return found, nil
}

// Verify checks canonical encoding, SHA256, sequence, previous hash, UTC time,
// metadata and exact committed snapshot length. New appends are not part of this
// verification. It shares the single-query admission gate with Lookup.
func (s *Store) Verify() error {
	snapshot, err := s.beginRead()
	if err != nil {
		return err
	}
	defer s.endRead()
	return s.verifySnapshot(snapshot, nil)
}

func (s *Store) Health() Health {
	s.mu.Lock()
	defer s.mu.Unlock()
	h := Health{Available: !s.closed && s.failure == nil && !s.full, Closed: s.closed, Full: s.full, Records: s.sequence, Bytes: s.size, IndexedEntries: len(s.index), MaxIndexEntries: s.options.MaxIndexEntries, MaxRecordBytes: s.options.MaxRecordBytes, MaxFileBytes: s.options.MaxFileBytes, LastHash: s.lastHash}
	if s.failure != nil {
		h.Error = "UNAVAILABLE"
	} else if s.closed {
		h.Error = "CLOSED"
	} else if s.full {
		h.Error = "FULL"
	}
	return h
}

// Close is idempotent. Failed close is reported and the in-process ownership
// reservation is retained, since the OS handle's state may be uncertain.
func (s *Store) Close() error {
	s.closeMu.Lock()
	defer s.closeMu.Unlock()
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()
	// No new reader can Add after closed was set under the same mutex.
	s.readers.Wait()
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.file.Close(); err != nil {
		s.failure = err
		return err
	}
	openPaths.Delete(s.path)
	return nil
}

func (s *Store) ready() error {
	if s.closed {
		return ErrClosed
	}
	if s.failure != nil {
		return errors.Join(ErrUnavailable, s.failure)
	}
	return nil
}

func (s *Store) fail(err error) error { s.failure = err; return errors.Join(ErrUnavailable, err) }

func (s *Store) addIndex(trace string, offset int64) {
	item := indexEntry{trace, offset}
	if len(s.index) < s.options.MaxIndexEntries {
		s.index = append(s.index, item)
		return
	}
	s.index[s.nextIndex] = item
	s.nextIndex = (s.nextIndex + 1) % s.options.MaxIndexEntries
}

func (s *Store) scan(visit func(Entry, int64)) (uint64, string, int64, error) {
	info, err := s.file.Stat()
	if err != nil {
		return 0, "", 0, err
	}
	size := info.Size()
	if size > s.options.MaxFileBytes {
		return 0, "", 0, ErrFull
	}
	seq, hash, offset, err := scanPrefix(s.file, size, s.options.MaxRecordBytes, visit)
	if err != nil {
		return seq, hash, offset, err
	}
	after, err := s.file.Stat()
	if err != nil {
		return 0, "", offset, err
	}
	if after.Size() != size {
		return 0, "", offset, ErrCorrupt
	}
	return seq, hash, offset, nil
}

func scanPrefix(file io.ReaderAt, size int64, maxRecordBytes int, visit func(Entry, int64)) (uint64, string, int64, error) {
	r := bufio.NewReaderSize(io.NewSectionReader(file, 0, size), maxRecordBytes+1)
	seq, prev, offset := uint64(0), genesis, int64(0)
	for {
		line, readErr := r.ReadSlice(10)
		if readErr == io.EOF && len(line) == 0 {
			break
		}
		if readErr != nil || len(line) > maxRecordBytes {
			return 0, "", offset, fmt.Errorf("%w at offset %d", ErrCorrupt, offset)
		}
		e, err := decode(line[:len(line)-1])
		if err != nil || e.Sequence != seq+1 || e.PrevHash != prev || e.Record.CorrectionOf >= e.Sequence || (e.Record.CorrectionOf != 0 && e.Record.EventType != "CORRECTION") {
			return 0, "", offset, fmt.Errorf("%w at offset %d", ErrCorrupt, offset)
		}
		if visit != nil {
			visit(e, offset)
		}
		seq, prev = e.Sequence, e.Hash
		offset += int64(len(line))
	}
	if offset != size {
		return 0, "", offset, ErrCorrupt
	}
	return seq, prev, offset, nil
}

func pathKey(path string) string {
	// Windows paths are case-insensitive. Unix lock files use the original path.
	if filepath.Separator == 92 {
		return strings.ToLower(path)
	}
	return path
}
