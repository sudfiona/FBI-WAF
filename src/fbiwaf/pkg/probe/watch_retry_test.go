package probe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func writeWatchFixture(t *testing.T, path, data string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestWatcherRetryPreservesTransientChanges(t *testing.T) {
	for _, change := range []string{"created", "modified", "deleted"} {
		t.Run(change, func(t *testing.T) {
			w, root := fixtureWatcher(t, true)
			file := filepath.Join(root, "private-name.php")
			if change != "created" {
				writeWatchFixture(t, file, "old")
			}
			if _, err := w.scan(context.Background(), fixtureOpen); err != nil {
				t.Fatal(err)
			}
			if change == "deleted" {
				if err := os.Remove(file); err != nil {
					t.Fatal(err)
				}
			} else {
				writeWatchFixture(t, file, "<?php eval($private);")
			}
			var attempts []Event
			w.report = func(event Event) error {
				attempts = append(attempts, event)
				return ErrQueueFull
			}
			first, err := w.scan(context.Background(), fixtureOpen)
			if !errors.Is(err, ErrQueueFull) || len(first) != 1 {
				t.Fatal(first, err)
			}
			if change == "created" {
				if err := os.Remove(file); err != nil {
					t.Fatal(err)
				}
			} else {
				writeWatchFixture(t, file, "old")
			}
			var delivered []Event
			w.report = func(event Event) error {
				delivered = append(delivered, event)
				return nil
			}
			retried, err := w.scan(context.Background(), fixtureOpen)
			if err != nil || len(retried) != 2 || len(delivered) != 2 {
				t.Fatal(retried, delivered, err)
			}
			if !reflect.DeepEqual(first[0], delivered[0]) || !reflect.DeepEqual(attempts[0], delivered[0]) {
				t.Fatal("retry changed event identity, timestamp, or evidence")
			}
			if delivered[1].EventID == delivered[0].EventID {
				t.Fatal("reverse transition reused original event ID")
			}
			encoded, err := json.Marshal(delivered)
			if err != nil || strings.Contains(string(encoded), "private-name") || strings.Contains(string(encoded), "$private") || strings.Contains(string(encoded), root) {
				t.Fatal("retry exposed raw file evidence", err)
			}
			if events, err := w.scan(context.Background(), fixtureOpen); err != nil || len(events) != 0 || len(delivered) != 2 {
				t.Fatal(events, delivered, err)
			}
		})
	}
}

func TestWatcherRetryOnlyUnacknowledgedEventsDuringChanges(t *testing.T) {
	w, root := fixtureWatcher(t, true)
	ctx := context.Background()
	if _, err := w.scan(ctx, fixtureOpen); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a", "b", "c"} {
		writeWatchFixture(t, filepath.Join(root, name), "new")
	}
	var acknowledged []Event
	w.report = func(event Event) error {
		if event.Path == "path-sha256:"+digest("root0/b") {
			return ErrQueueFull
		}
		acknowledged = append(acknowledged, event)
		return nil
	}
	first, err := w.scan(ctx, fixtureOpen)
	if !errors.Is(err, ErrQueueFull) || len(first) != 3 || len(acknowledged) != 1 {
		t.Fatal(first, acknowledged, err)
	}
	if len(w.previous) != 3 {
		t.Fatal("failed sink rolled back complete observation")
	}
	writeWatchFixture(t, filepath.Join(root, "b"), "changed-again")
	second, err := w.scan(ctx, fixtureOpen)
	if !errors.Is(err, ErrQueueFull) || len(second) != 3 || !reflect.DeepEqual(first[1:], second[:2]) || second[2].EventType != "file_modified" {
		t.Fatal(first, second, err)
	}
	w.report = func(event Event) error {
		acknowledged = append(acknowledged, event)
		return nil
	}
	third, err := w.scan(ctx, fixtureOpen)
	if err != nil || !reflect.DeepEqual(second, third) || len(acknowledged) != 4 || len(w.pending) != 0 {
		t.Fatal(second, third, acknowledged, err)
	}
	if events, err := w.scan(ctx, fixtureOpen); err != nil || len(events) != 0 || len(acknowledged) != 4 {
		t.Fatal(events, acknowledged, err)
	}
}

func TestWatcherRetryDrainsDespiteIncompleteScan(t *testing.T) {
	w, root := fixtureWatcher(t, true)
	ctx := context.Background()
	writeWatchFixture(t, filepath.Join(root, "a"), "old")
	if _, err := w.scan(ctx, fixtureOpen); err != nil {
		t.Fatal(err)
	}
	writeWatchFixture(t, filepath.Join(root, "a"), "new")
	w.report = func(Event) error { return ErrQueueFull }
	first, err := w.scan(ctx, fixtureOpen)
	if !errors.Is(err, ErrQueueFull) || len(first) != 1 {
		t.Fatal(first, err)
	}
	baseline := w.previous["root0/a"]
	writeWatchFixture(t, filepath.Join(root, "b"), "extra")
	w.cfg.MaxFiles = 1
	var delivered []Event
	w.report = func(event Event) error { delivered = append(delivered, event); return nil }
	events, err := w.scan(ctx, fixtureOpen)
	if err == nil || !strings.Contains(err.Error(), "file count budget") || !reflect.DeepEqual(first, events) || !reflect.DeepEqual(first, delivered) {
		t.Fatal(first, events, delivered, err)
	}
	if len(w.previous) != 1 || w.previous["root0/a"] != baseline || len(w.pending) != 0 {
		t.Fatal("incomplete scan replaced baseline or lost ACK")
	}
	w.cfg.MaxFiles = 10
	events, err = w.scan(ctx, fixtureOpen)
	if err != nil || len(events) != 1 || events[0].EventType != "file_created" {
		t.Fatal(events, err)
	}
}

func TestWatcherRetryQueueIsBoundedAndOverflowObservable(t *testing.T) {
	w, root := fixtureWatcher(t, true)
	ctx := context.Background()
	if _, err := w.scan(ctx, fixtureOpen); err != nil {
		t.Fatal(err)
	}
	w.pending = make([]Event, maxWatchPending)
	for i := range w.pending {
		w.pending[i] = Event{EventID: fmt.Sprintf("pending-%d", i), OccurredAt: 123}
	}
	oldest := w.pending[0]
	attempts := 0
	w.report = func(Event) error { attempts++; return ErrQueueFull }
	for i := 0; i < 3; i++ {
		writeWatchFixture(t, filepath.Join(root, "churning"), fmt.Sprintf("revision-%d", i))
		_, err := w.scan(ctx, fixtureOpen)
		if !errors.Is(err, ErrQueueFull) || !errors.Is(err, ErrWatchPendingFull) || len(w.pending) != maxWatchPending || w.Dropped() != uint64(i+1) || attempts != i+1 {
			t.Fatal(len(w.pending), w.Dropped(), err)
		}
		if !reflect.DeepEqual(w.pending[0], oldest) || len(w.previous) != 1 {
			t.Fatal("overflow replaced oldest event or rolled back baseline")
		}
	}
	count := 0
	w.report = func(Event) error { count++; return nil }
	events, err := w.scan(ctx, fixtureOpen)
	if err != nil || len(events) != maxWatchPending || count != maxWatchPending || len(w.pending) != 0 || w.Dropped() != 3 {
		t.Fatal(len(events), count, len(w.pending), w.Dropped(), err)
	}
	if events, err := w.scan(ctx, fixtureOpen); err != nil || len(events) != 0 {
		t.Fatal("overflow rollback fabricated another change", len(events), err)
	}
}

func TestWatcherRetryWithoutRunTransfersEventsToCaller(t *testing.T) {
	w, root := fixtureWatcher(t, true)
	ctx := context.Background()
	if _, err := w.scan(ctx, fixtureOpen); err != nil {
		t.Fatal(err)
	}
	writeWatchFixture(t, filepath.Join(root, "a"), "created")
	w.report = func(Event) error { return ErrQueueFull }
	first, err := w.scan(ctx, fixtureOpen)
	if !errors.Is(err, ErrQueueFull) || len(first) != 1 {
		t.Fatal(first, err)
	}
	w.report = nil
	events, err := w.scan(ctx, fixtureOpen)
	if err != nil || !reflect.DeepEqual(first, events) || len(w.pending) != 0 {
		t.Fatal(events, len(w.pending), err)
	}
	if events, err := w.scan(ctx, fixtureOpen); err != nil || len(events) != 0 {
		t.Fatal(events, err)
	}
	writeWatchFixture(t, filepath.Join(root, "b"), "created-without-sink")
	if events, err := w.scan(ctx, fixtureOpen); err != nil || len(events) != 1 || len(w.pending) != 0 {
		t.Fatal(events, len(w.pending), err)
	}
}

func TestWatcherRetryCancellationPreservesUnattemptedEvents(t *testing.T) {
	w, root := fixtureWatcher(t, true)
	if _, err := w.scan(context.Background(), fixtureOpen); err != nil {
		t.Fatal(err)
	}
	writeWatchFixture(t, filepath.Join(root, "a"), "one")
	writeWatchFixture(t, filepath.Join(root, "b"), "two")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	w.report = func(Event) error { calls++; cancel(); return nil }
	first, err := w.scan(ctx, fixtureOpen)
	if !errors.Is(err, context.Canceled) || len(first) != 2 || calls != 1 || len(w.pending) != 1 {
		t.Fatal(first, calls, len(w.pending), err)
	}
	if _, err := w.scan(ctx, fixtureOpen); !errors.Is(err, context.Canceled) || calls != 1 || len(w.pending) != 1 {
		t.Fatal(calls, len(w.pending), err)
	}
	var delivered []Event
	w.report = func(event Event) error { delivered = append(delivered, event); return nil }
	retried, err := w.scan(context.Background(), fixtureOpen)
	if err != nil || len(retried) != 1 || !reflect.DeepEqual(retried[0], first[1]) || !reflect.DeepEqual(retried, delivered) {
		t.Fatal(first, retried, delivered, err)
	}
}
