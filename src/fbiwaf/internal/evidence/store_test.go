package evidence

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func record(trace string) Record {
	return Record{TraceID: trace, SiteID: "site-1", PolicyVersion: "p1", EventType: "final_verdict", FinalAction: "OBSERVE", Status: "PARTIAL", ExecutedModules: []string{"rules", "semantic"}, EffectiveWeights: map[string]float64{"semantic": 0.6, "rules": 0.4}, Diagnostics: []Diagnostic{{Module: "rules", Code: "EVIDENCE_OK", Status: "COMPLETE"}}, ModuleResults: []ModuleResult{{Module: "rules", Status: "COMPLETE", InputRef: "sha256:abc", Score: 0.3, Confidence: 0.9}}}
}

func openTest(t *testing.T, o Options) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "evidence.jsonl")
	s, err := Open(path, o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, path
}

func appendTest(t *testing.T, s *Store, r Record) Entry {
	t.Helper()
	e, err := s.Append(r)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestRecoveryAndExecutionHistory(t *testing.T) {
	s, path := openTest(t, Options{MaxIndexEntries: 1})
	first := appendTest(t, s, record("trace-1"))
	r := record("trace-1")
	r.EventType = "action_execution"
	r.ExecutionResult = "FORWARDED"
	r.Status = "COMPLETE"
	second := appendTest(t, s, r)
	r.ExecutionResult = "UPSTREAM_COMPLETED"
	third := appendTest(t, s, r)
	appendTest(t, s, record("other")) // Evict all trace-1 offsets, not its disk history.
	if first.Sequence != 1 || second.PrevHash != first.Hash || third.Sequence != 3 {
		t.Fatal("incorrect receipt chain")
	}
	if first.Time.Location() != time.UTC || first.Time.IsZero() {
		t.Fatal("time not UTC")
	}
	if err := s.Verify(); err != nil {
		t.Fatal(err)
	}
	rows, err := s.Lookup("trace-1")
	if err != nil || len(rows) != 3 || rows[1].Record.ExecutionResult != "FORWARDED" || rows[2].Record.ExecutionResult != "UPSTREAM_COMPLETED" {
		t.Fatalf("history lost: %v %v", rows, err)
	}
	if h := s.Health(); h.Records != 4 || h.IndexedEntries != 1 || !h.Available {
		t.Fatalf("health %+v", h)
	}
	if _, err = s.Lookup("missing"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	restarted, err := Open(path, Options{MaxIndexEntries: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	rows, err = restarted.Lookup("trace-1")
	if err != nil || len(rows) != 3 {
		t.Fatalf("restart %v %v", rows, err)
	}
	next := appendTest(t, restarted, record("trace-next"))
	if next.Sequence != 5 {
		t.Fatal(next.Sequence)
	}
}

func TestMetadataAndReceiptIsolation(t *testing.T) {
	s, _ := openTest(t, Options{})
	r := record("trace")
	receipt := appendTest(t, s, r)
	r.ExecutedModules[0] = "changed"
	r.EffectiveWeights["rules"] = 0.9
	r.Diagnostics[0].Code = "changed"
	r.ModuleResults[0].Module = "changed"
	if receipt.Record.ExecutedModules[0] != "rules" || receipt.Record.EffectiveWeights["rules"] != 0.4 || receipt.Record.Diagnostics[0].Code != "EVIDENCE_OK" || receipt.Record.ModuleResults[0].Module != "rules" {
		t.Fatal("receipt aliases producer")
	}
	receipt.Record.EffectiveWeights["rules"] = 0.1
	rows, err := s.Lookup("trace")
	if err != nil || rows[0].Record.EffectiveWeights["rules"] != 0.4 {
		t.Fatal("lookup aliases receipt")
	}
	for _, bad := range []string{"/path?password=abc", "Cookie:abc", "Bearer abc", "raw payload", string([]byte{97, 10, 98}), strings.Repeat("a", 161)} {
		r := record("trace")
		r.ReasonCode = bad
		if _, err := s.Append(r); !errors.Is(err, ErrInvalidRecord) {
			t.Fatalf("accepted %q: %v", bad, err)
		}
	}
}

func TestTamperAndTruncationRefuseOpenWithoutRepair(t *testing.T) {
	cases := map[string]func([]byte) []byte{
		"hash":              func(b []byte) []byte { return bytes.Replace(b, []byte("OBSERVE"), []byte("BLOCKED"), 1) },
		"truncated-newline": func(b []byte) []byte { return b[:len(b)-1] },
		"truncated-record":  func(b []byte) []byte { return b[:len(b)/3] },
		"garbage-tail":      func(b []byte) []byte { return append(b, []byte("garbage")...) },
		"noncanonical":      func(b []byte) []byte { return append([]byte(" "), b...) },
		"unknown-field":     func(b []byte) []byte { return bytes.Replace(b, []byte("{"), []byte("{\"payload\":\"secret\","), 1) },
		"reordered": func(b []byte) []byte {
			lines := bytes.SplitAfter(b, []byte{10})
			return append(append([]byte{}, lines[1]...), lines[0]...)
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			s, path := openTest(t, Options{})
			appendTest(t, s, record("trace"))
			appendTest(t, s, record("second"))
			_ = s.Close()
			original, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			damaged := mutate(original)
			if err = os.WriteFile(path, damaged, 0600); err != nil {
				t.Fatal(err)
			}
			if opened, err := Open(path, Options{}); !errors.Is(err, ErrCorrupt) {
				if opened != nil {
					opened.Close()
				}
				t.Fatalf("want corrupt, got %v", err)
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(after, damaged) {
				t.Fatal("Open modified corrupt disk")
			}
		})
	}
}

func TestCapacityNeverEvictsDisk(t *testing.T) {
	s, path := openTest(t, Options{MaxFileBytes: 2200, MaxIndexEntries: 2})
	var successful int
	for {
		_, err := s.Append(record(fmt.Sprintf("trace-%d", successful)))
		if errors.Is(err, ErrFull) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		successful++
	}
	if successful == 0 {
		t.Fatal("no record fit")
	}
	before := s.Health()
	if !before.Full || before.Available || before.Bytes > 2200 || before.IndexedEntries > 2 {
		t.Fatalf("health %+v", before)
	}
	if _, err := s.Append(record("another")); !errors.Is(err, ErrFull) {
		t.Fatal(err)
	}
	if after := s.Health(); after.Records != before.Records || after.Bytes != before.Bytes {
		t.Fatal("capacity eviction")
	}
	rows, err := s.Lookup("trace-0")
	if err != nil || len(rows) != 1 {
		t.Fatal("old evidence gone", err)
	}
	_ = s.Close()
	b, err := os.ReadFile(path)
	if err != nil || int64(len(b)) != before.Bytes {
		t.Fatal("disk changed", err)
	}
	if _, err := Open(path, Options{MaxFileBytes: 1}); !errors.Is(err, ErrFull) {
		t.Fatal(err)
	}
}

func TestOversizeDoesNotPoisonStore(t *testing.T) {
	s, _ := openTest(t, Options{MaxRecordBytes: 1024})
	r := record("trace")
	r.Diagnostics = make([]Diagnostic, 20)
	for i := range r.Diagnostics {
		r.Diagnostics[i] = Diagnostic{Module: "rules", Code: strings.Repeat("a", 100)}
	}
	if _, err := s.Append(r); !errors.Is(err, ErrRecordTooLarge) {
		t.Fatal(err)
	}
	if s.Health().Records != 0 {
		t.Fatal("oversize changed head")
	}
	appendTest(t, s, record("small"))
}

func TestConcurrentSerialAppendLookupAndVerify(t *testing.T) {
	s, _ := openTest(t, Options{MaxIndexEntries: 3})
	const workers = 8
	const count = 12
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < count; i++ {
				r := record(fmt.Sprintf("trace-%d", w))
				r.EventType = "action_execution"
				if _, err := s.Append(r); err != nil {
					errs <- err
					return
				}
				if _, err := s.Lookup(r.TraceID); err != nil && !errors.Is(err, ErrBusy) {
					errs <- err
					return
				}
				if err := s.Verify(); err != nil && !errors.Is(err, ErrBusy) {
					errs <- err
					return
				}
				_ = s.Health()
			}
		}(w)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if s.Health().Records != workers*count {
		t.Fatal(s.Health())
	}
	for w := 0; w < workers; w++ {
		rows, err := s.Lookup(fmt.Sprintf("trace-%d", w))
		if err != nil || len(rows) != count {
			t.Fatal(len(rows), err)
		}
	}
}

func TestCanonicalHashStableAcrossMapOrder(t *testing.T) {
	e := Entry{Version: 1, Sequence: 1, Time: time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC), PrevHash: genesis, Record: record("trace")}
	a, err := entryHash(e)
	if err != nil {
		t.Fatal(err)
	}
	e.Record.EffectiveWeights = map[string]float64{"rules": 0.4, "semantic": 0.6}
	b, err := entryHash(e)
	if err != nil || a != b {
		t.Fatal("noncanonical hash", err)
	}
	e.Hash = a
	encoded, _ := json.Marshal(e)
	if _, err = decode(encoded); err != nil {
		t.Fatal(err)
	}
}

func TestCloseAndExclusiveOwnership(t *testing.T) {
	s, path := openTest(t, Options{})
	if other, err := Open(path, Options{}); !errors.Is(err, ErrLocked) {
		if other != nil {
			other.Close()
		}
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Append(record("trace")); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
	if _, err := s.Lookup("trace"); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
	if err := s.Verify(); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
	if h := s.Health(); !h.Closed || h.Available {
		t.Fatal(h)
	}
	again, err := Open(path, Options{})
	if err != nil {
		t.Fatal(err)
	}
	again.Close()
}
