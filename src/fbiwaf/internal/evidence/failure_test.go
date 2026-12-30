package evidence

import (
	"bytes"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"testing"
)

var errInjected = errors.New("injected disk failure")

type failingFile struct {
	diskFile
	mode    string
	synced  bool
	written bool
}

func (f *failingFile) Write(b []byte) (int, error) {
	f.written = true
	switch f.mode {
	case "write":
		return 0, errInjected
	case "partial":
		n, err := f.diskFile.Write(b[:len(b)/2])
		if err != nil {
			return n, err
		}
		return n, errInjected
	case "short":
		return f.diskFile.Write(b[:len(b)/2])
	default:
		return f.diskFile.Write(b)
	}
}
func (f *failingFile) Sync() error {
	f.synced = true
	if f.mode == "sync" {
		return errInjected
	}
	return f.diskFile.Sync()
}
func (f *failingFile) Stat() (os.FileInfo, error) {
	if f.mode == "stat" {
		return nil, errInjected
	}
	return f.diskFile.Stat()
}
func (f *failingFile) ReadAt(b []byte, offset int64) (int, error) {
	if f.mode == "read" {
		return 0, errInjected
	}
	return f.diskFile.ReadAt(b, offset)
}

func TestWriteSyncAndShortWriteFailure(t *testing.T) {
	for _, mode := range []string{"write", "partial", "short", "sync", "stat"} {
		t.Run(mode, func(t *testing.T) {
			s, path := openTest(t, Options{})
			appendTest(t, s, record("committed"))
			before := s.Health()
			f := &failingFile{diskFile: s.file, mode: mode}
			s.file = f
			receipt, err := s.Append(record("uncertain"))
			if !errors.Is(err, ErrUnavailable) || receipt.Sequence != 0 {
				t.Fatalf("false acknowledgement: %+v %v", receipt, err)
			}
			if mode == "short" && !errors.Is(err, io.ErrShortWrite) {
				t.Fatal(err)
			}
			if h := s.Health(); h.Available || h.Records != before.Records || h.LastHash != before.LastHash || h.Bytes != before.Bytes {
				t.Fatalf("failed append mutated acknowledged head: %+v", h)
			}
			if _, err = s.Append(record("retry")); !errors.Is(err, ErrUnavailable) {
				t.Fatal(err)
			}
			if _, err = s.Lookup("committed"); !errors.Is(err, ErrUnavailable) {
				t.Fatal(err)
			}
			if err = s.Verify(); !errors.Is(err, ErrUnavailable) {
				t.Fatal(err)
			}
			_ = s.Close()
			persisted, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			reopened, err := Open(path, Options{})
			if mode == "partial" || mode == "short" {
				if !errors.Is(err, ErrCorrupt) {
					if reopened != nil {
						reopened.Close()
					}
					t.Fatal(err)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				want := uint64(1)
				if mode == "sync" {
					want = 2
				}
				if reopened.Health().Records != want {
					t.Fatal(reopened.Health())
				}
				reopened.Close()
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(after, persisted) {
				t.Fatal("failure/reopen rewrote evidence")
			}
		})
	}
}

func TestAcknowledgementFollowsSync(t *testing.T) {
	s, _ := openTest(t, Options{})
	f := &failingFile{diskFile: s.file}
	s.file = f
	appendTest(t, s, record("trace"))
	if !f.written || !f.synced {
		t.Fatal("append acknowledged without write+sync")
	}
}

func TestReadFailurePoisonsStore(t *testing.T) {
	s, _ := openTest(t, Options{})
	appendTest(t, s, record("trace"))
	s.file = &failingFile{diskFile: s.file, mode: "read"}
	if err := s.Verify(); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
	if s.Health().Available {
		t.Fatal("read failure hidden")
	}
}

func TestVerifyDetectsAcknowledgedSuffixDeletion(t *testing.T) {
	s, path := openTest(t, Options{})
	appendTest(t, s, record("trace"))
	// Windows denies Truncate on an append-only handle. Release its advisory
	// lock and replace only the test handle to simulate external suffix deletion.
	if err := s.file.Close(); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	s.file = f
	if err := f.Truncate(0); err != nil {
		t.Fatal(err)
	}
	if err := lockFile(f); err != nil {
		t.Fatal(err)
	}
	if err := s.Verify(); !errors.Is(err, ErrCorrupt) {
		t.Fatal(err)
	}
}

func TestAppendDetectsExternalSizeChange(t *testing.T) {
	s, _ := openTest(t, Options{})
	appendTest(t, s, record("trace"))
	if _, err := s.file.Write([]byte{10}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Append(record("second")); !errors.Is(err, ErrCorrupt) {
		t.Fatal(err)
	}
}

func TestInvalidRecordsAndOptions(t *testing.T) {
	s, _ := openTest(t, Options{})
	edits := []func(*Record){
		func(r *Record) { r.TraceID = "" }, func(r *Record) { r.SiteID = "" }, func(r *Record) { r.PolicyVersion = "" }, func(r *Record) { r.EventType = "" },
		func(r *Record) { r.Score = math.NaN() }, func(r *Record) { r.Confidence = math.Inf(1) }, func(r *Record) { r.DurationNS = -1 },
		func(r *Record) { r.EffectiveWeights["rules"] = -1 }, func(r *Record) { r.EffectiveWeights["/query?key=secret"] = 0.1 },
		func(r *Record) { r.ModuleResults[0].Confidence = 2 }, func(r *Record) { r.Diagnostics = make([]Diagnostic, 129) },
		func(r *Record) { r.CorrectionOf = 4 }, func(r *Record) { r.CorrectionOf = 1 },
	}
	for i, edit := range edits {
		r := record("trace")
		edit(&r)
		if _, err := s.Append(r); !errors.Is(err, ErrInvalidRecord) {
			t.Fatalf("case %d: %v", i, err)
		}
	}
	for _, o := range []Options{{MaxFileBytes: -1}, {MaxIndexEntries: -1}, {MaxIndexEntries: 1000001}, {MaxRecordBytes: 1}, {MaxRecordBytes: 17000000}} {
		if opened, err := Open(filepath.Join(t.TempDir(), "log"), o); err == nil {
			opened.Close()
			t.Fatal("accepted invalid options")
		}
	}
	if _, err := s.Lookup("/query?a=b"); !errors.Is(err, ErrInvalidRecord) {
		t.Fatal(err)
	}
	if _, err := Open(filepath.Join(t.TempDir(), "missing", "log"), Options{}); err == nil {
		t.Fatal("missing parent should fail")
	}
}

func TestCorrectionOnlyAppends(t *testing.T) {
	s, _ := openTest(t, Options{})
	first := appendTest(t, s, record("trace"))
	r := record("trace")
	r.EventType = "CORRECTION"
	r.CorrectionOf = first.Sequence
	r.Status = "CORRECTED"
	appendTest(t, s, r)
	rows, err := s.Lookup("trace")
	if err != nil || len(rows) != 2 || rows[0].Record.Status != "PARTIAL" || rows[1].Record.CorrectionOf != 1 {
		t.Fatal(rows, err)
	}
}
