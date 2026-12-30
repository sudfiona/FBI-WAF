package evidence

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"
)

func TestOSLockIndependentOfPathRegistry(t *testing.T) {
	_, path := openTest(t, Options{})
	f, err := os.OpenFile(path, os.O_RDWR|os.O_APPEND, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := lockFile(f); err == nil {
		t.Fatal("second OS handle acquired exclusive writer lock")
	}
}

func TestLiveMetadataTamperIsDetected(t *testing.T) {
	s, path := openTest(t, Options{})
	appendTest(t, s, record("trace"))
	before := make([]byte, s.Health().Bytes)
	if _, err := s.file.ReadAt(before, 0); err != nil {
		t.Fatal(err)
	}
	position := bytes.Index(before, []byte("OBSERVE"))
	if position < 0 {
		t.Fatal("missing action")
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.WriteAt([]byte("BLOCKED"), int64(position))
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Lookup("trace"); !errors.Is(err, ErrCorrupt) {
		t.Fatal(err)
	}
	if s.Health().Available {
		t.Fatal("tamper hidden")
	}
}

func TestSequenceLinkAndUTCValidation(t *testing.T) {
	for _, name := range []string{"sequence", "previous", "version", "nonutc", "zero-time", "future-correction"} {
		t.Run(name, func(t *testing.T) {
			s, path := openTest(t, Options{})
			e := appendTest(t, s, record("trace"))
			s.Close()
			switch name {
			case "sequence":
				e.Sequence = 2
			case "previous":
				e.PrevHash = e.Hash
			case "version":
				e.Version = 2
			case "nonutc":
				e.Time = e.Time.In(time.FixedZone("offset", 3600))
			case "zero-time":
				e.Time = time.Time{}
			case "future-correction":
				e.Record.EventType = "CORRECTION"
				e.Record.CorrectionOf = 1
			}
			e.Hash, _ = entryHash(e)
			b, _ := json.Marshal(e)
			b = append(b, 10)
			if err := os.WriteFile(path, b, 0600); err != nil {
				t.Fatal(err)
			}
			if opened, err := Open(path, Options{}); !errors.Is(err, ErrCorrupt) {
				if opened != nil {
					opened.Close()
				}
				t.Fatal(err)
			}
		})
	}
}

func TestOversizedExistingLineRefused(t *testing.T) {
	s, path := openTest(t, Options{})
	appendTest(t, s, record("trace"))
	s.Close()
	if opened, err := Open(path, Options{MaxRecordBytes: 256}); !errors.Is(err, ErrCorrupt) {
		if opened != nil {
			opened.Close()
		}
		t.Fatal(err)
	}
}
