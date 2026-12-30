package evidence

import "errors"

type readSnapshot struct {
	file     diskFile
	size     int64
	sequence uint64
	hash     string
}

// beginRead snapshots only the fsync-confirmed boundary. Add and Close's closed
// transition share mu, so Wait cannot race a new reader registration.
func (s *Store) beginRead() (readSnapshot, error) {
	if !s.queryMu.TryLock() {
		return readSnapshot{}, ErrBusy
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ready(); err != nil {
		s.queryMu.Unlock()
		return readSnapshot{}, err
	}
	info, err := s.file.Stat()
	if err != nil {
		s.queryMu.Unlock()
		return readSnapshot{}, s.fail(err)
	}
	if info.Size() != s.size {
		s.queryMu.Unlock()
		return readSnapshot{}, s.fail(ErrCorrupt)
	}
	snapshot := readSnapshot{s.file, s.size, s.sequence, s.lastHash}
	s.readers.Add(1)
	return snapshot, nil
}

func (s *Store) endRead() {
	s.readers.Done()
	s.queryMu.Unlock()
}

func (s *Store) verifySnapshot(snapshot readSnapshot, visit func(Entry, int64)) error {
	seq, hash, size, err := scanPrefix(snapshot.file, snapshot.size, s.options.MaxRecordBytes, visit)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		return s.fail(err)
	}
	if seq != snapshot.sequence || hash != snapshot.hash || size != snapshot.size {
		return s.fail(ErrCorrupt)
	}
	// Another operation may have observed a disk failure while this reader ran.
	// Close alone does not invalidate this successfully verified older prefix.
	if s.failure != nil {
		return errors.Join(ErrUnavailable, s.failure)
	}
	return nil
}
