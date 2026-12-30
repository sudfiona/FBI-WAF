package evidence

import (
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// gateRead stalls real disk ReaderAt without holding Store.mu. It records the
// largest requested boundary, proving appended bytes never enter an older query.
type gateRead struct {
	diskFile
	once    sync.Once
	entered chan struct{}
	release chan struct{}
	maxRead atomic.Int64
}

func (f *gateRead) ReadAt(b []byte, offset int64) (int, error) {
	end := offset + int64(len(b))
	for {
		old := f.maxRead.Load()
		if old >= end || f.maxRead.CompareAndSwap(old, end) {
			break
		}
	}
	f.once.Do(func() { close(f.entered); <-f.release })
	return f.diskFile.ReadAt(b, offset)
}
func gateStore(s *Store) *gateRead {
	g := &gateRead{diskFile: s.file, entered: make(chan struct{}), release: make(chan struct{})}
	s.file = g
	return g
}
func receive[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case value := <-ch:
		return value
	case <-time.After(5 * time.Second):
		t.Fatal("operation timed out")
		var zero T
		return zero
	}
}

func TestSnapshotLookupDoesNotBlockAppendAndRejectsParallelQueries(t *testing.T) {
	s, _ := openTest(t, Options{})
	appendTest(t, s, record("same"))
	boundary := s.Health().Bytes
	gate := gateStore(s)
	type result struct {
		rows []Entry
		err  error
	}
	query := make(chan result, 1)
	go func() { rows, err := s.Lookup("same"); query <- result{rows, err} }()
	receive(t, gate.entered)
	if _, err := s.Lookup("same"); !errors.Is(err, ErrBusy) {
		t.Fatal(err)
	}
	if err := s.Verify(); !errors.Is(err, ErrBusy) {
		t.Fatal(err)
	}
	written := make(chan error, 1)
	go func() { _, err := s.Append(record("same")); written <- err }()
	if err := receive(t, written); err != nil {
		t.Fatal(err)
	} // Must finish while scan is stalled.
	close(gate.release)
	got := receive(t, query)
	if got.err != nil || len(got.rows) != 1 || got.rows[0].Sequence != 1 {
		t.Fatalf("snapshot %+v %v", got.rows, got.err)
	}
	if gate.maxRead.Load() > boundary {
		t.Fatalf("read %d beyond committed snapshot %d", gate.maxRead.Load(), boundary)
	}
	rows, err := s.Lookup("same")
	if err != nil || len(rows) != 2 {
		t.Fatal(len(rows), err)
	}
	if !s.Health().Available {
		t.Fatal("concurrent append falsely flagged corruption")
	}
}

func TestSnapshotVerifyDoesNotBlockAppend(t *testing.T) {
	s, _ := openTest(t, Options{})
	appendTest(t, s, record("first"))
	gate := gateStore(s)
	verified := make(chan error, 1)
	go func() { verified <- s.Verify() }()
	receive(t, gate.entered)
	written := make(chan error, 1)
	go func() { _, err := s.Append(record("second")); written <- err }()
	if err := receive(t, written); err != nil {
		t.Fatal(err)
	}
	close(gate.release)
	if err := receive(t, verified); err != nil {
		t.Fatal(err)
	}
	if err := s.Verify(); err != nil {
		t.Fatal(err)
	}
}

func TestCloseWaitsForSnapshotRead(t *testing.T) {
	s, _ := openTest(t, Options{})
	appendTest(t, s, record("trace"))
	gate := gateStore(s)
	queried := make(chan error, 1)
	go func() { _, err := s.Lookup("trace"); queried <- err }()
	receive(t, gate.entered)
	closed := make(chan error, 1)
	go func() { closed <- s.Close() }()
	select {
	case err := <-closed:
		t.Fatalf("closed active ReaderAt: %v", err)
	case <-time.After(30 * time.Millisecond):
	}
	if !s.Health().Closed {
		t.Fatal("Close has not rejected new work")
	}
	if _, err := s.Append(record("late")); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
	close(gate.release)
	if err := receive(t, queried); err != nil {
		t.Fatal(err)
	}
	if err := receive(t, closed); err != nil {
		t.Fatal(err)
	}
}

func TestQueryLimitDoesNotReturnPartialOrPoisonStore(t *testing.T) {
	s, _ := openTest(t, Options{MaxLookupEntries: 2})
	for i := 0; i < 3; i++ {
		appendTest(t, s, record("trace"))
	}
	rows, err := s.Lookup("trace")
	if !errors.Is(err, ErrQueryLimit) || rows != nil {
		t.Fatal(len(rows), err)
	}
	if !s.Health().Available {
		t.Fatal("query limit poisoned writes")
	}
	appendTest(t, s, record("other"))
	if err := s.Verify(); err != nil {
		t.Fatal(err)
	}
}

func TestQueryLimitStillVerifiesEntireSnapshot(t *testing.T) {
	s, path := openTest(t, Options{MaxLookupEntries: 1})
	for i := 0; i < 3; i++ {
		appendTest(t, s, record("trace"))
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.WriteAt([]byte("!"), s.Health().Bytes-3)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	rows, err := s.Lookup("trace")
	if !errors.Is(err, ErrCorrupt) || rows != nil {
		t.Fatal(len(rows), err)
	}
	if s.Health().Available {
		t.Fatal("tail corruption hidden by query limit")
	}
}

func TestInvalidQueryCapacity(t *testing.T) {
	for _, limit := range []int{-1, 1025} {
		if _, err := normalizeOptions(Options{MaxLookupEntries: limit}); err == nil {
			t.Fatal("invalid query limit accepted")
		}
	}
}
