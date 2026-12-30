package probe

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

// Use the real reporter and disk spool without starting its network worker.
func expiryReviewClient(t *testing.T) *Client {
	t.Helper()
	cfg := Config{SiteID: "site1", ProbeID: "probe1", Retention: time.Hour, MaxEventBytes: 8192, SpoolDir: filepath.Join(t.TempDir(), "spool"), SpoolMaxBytes: 1 << 20, SpoolMaxCount: 16}
	sp, err := openSpool(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unlockSpool(sp.lock) })
	return &Client{cfg: cfg, spool: sp, queue: make(chan packet, 16)}
}

func TestExpiryReviewProcessRealReporterRecovery(t *testing.T) {
	for _, future := range []bool{false, true} {
		t.Run(stringBool(future), func(t *testing.T) {
			ctx := context.Background()
			m, _ := NewScopedProcessMonitor(ProcessConfig{RootPIDs: []int{10}})
			current := map[string]processState{"10": proc("1", "100", "1000")}
			m.snapshot = func(context.Context) (map[string]processState, error) { return current, nil }
			if _, err := m.Scan(ctx); err != nil {
				t.Fatal(err)
			}
			current["20"] = proc("10", "101", "1000")
			m.poll(ctx, func(Event) error { return ErrQueueFull }, nil)
			if len(m.pending) != 1 {
				t.Fatal("failed event not retained", m.pending)
			}
			// Advance only the retained event's age, avoiding a real two-hour wait.
			delta := -2 * time.Hour
			if future {
				delta = 2 * time.Hour
			}
			m.pending[0].OccurredAt = time.Now().Add(delta).Unix()
			original := m.pending[0]
			current["30"] = proc("10", "102", "0")
			c := expiryReviewClient(t)
			var attempted []Event
			var diagnostics []error
			m.poll(ctx, func(e Event) error { attempted = append(attempted, e); return c.Report(e) }, func(err error) { diagnostics = append(diagnostics, err) })
			if future {
				if len(attempted) != 1 || len(m.pending) != 2 || m.Dropped() != 0 || len(c.spool.items) != 0 || m.pending[0] != original {
					t.Fatal("future timestamp must remain retryable", attempted, m.pending, m.Dropped(), c.spool.items)
				}
				return
			}
			if len(attempted) != 2 || len(m.pending) != 0 || m.Dropped() != 1 || len(diagnostics) != 1 || len(c.spool.items) != 1 || attempted[0] != original || attempted[1].AppPID != "30" || c.spool.items[0].id != attempted[1].EventID {
				t.Fatalf("expired head blocked fresh Web event: attempted=%+v pending=%+v dropped=%d diagnostics=%v spool=%+v", attempted, m.pending, m.Dropped(), diagnostics, c.spool.items)
			}
			m.poll(ctx, c.Report, nil)
			if m.Dropped() != 1 || len(c.spool.items) != 1 {
				t.Fatal("expiry counted or delivered twice", m.Dropped(), c.spool.items)
			}
		})
	}
}

func TestExpiryReviewWatcherRealReporterRecovery(t *testing.T) {
	for _, future := range []bool{false, true} {
		t.Run(stringBool(future), func(t *testing.T) {
			ctx := context.Background()
			w, root := fixtureWatcher(t, true)
			if _, err := w.scan(ctx, fixtureOpen); err != nil {
				t.Fatal(err)
			}
			writeWatchFixture(t, filepath.Join(root, "first.php"), "first")
			w.report = func(Event) error { return ErrQueueFull }
			if _, err := w.scan(ctx, fixtureOpen); !errors.Is(err, ErrQueueFull) || len(w.pending) != 1 {
				t.Fatal(err, w.pending)
			}
			delta := -2 * time.Hour
			if future {
				delta = 2 * time.Hour
			}
			w.pending[0].OccurredAt = time.Now().Add(delta).Unix()
			original := w.pending[0]
			writeWatchFixture(t, filepath.Join(root, "second.php"), "second")
			c := expiryReviewClient(t)
			var attempted []Event
			w.report = func(e Event) error { attempted = append(attempted, e); return c.Report(e) }
			_, err := w.scan(ctx, fixtureOpen)
			if future {
				if err == nil || len(attempted) != 1 || len(w.pending) != 2 || w.Dropped() != 0 || len(c.spool.items) != 0 || w.pending[0] != original {
					t.Fatal("future timestamp must remain retryable", err, attempted, w.pending, w.Dropped())
				}
				return
			}
			if err == nil || len(attempted) != 2 || len(w.pending) != 0 || w.Dropped() != 1 || len(c.spool.items) != 1 || attempted[0] != original || attempted[1].Path != "path-sha256:"+digest("root0/second.php") || c.spool.items[0].id != attempted[1].EventID {
				t.Fatalf("expired head blocked fresh file event: err=%v attempted=%+v pending=%+v dropped=%d spool=%+v", err, attempted, w.pending, w.Dropped(), c.spool.items)
			}
			if _, err := w.scan(ctx, fixtureOpen); err != nil || w.Dropped() != 1 || len(c.spool.items) != 1 {
				t.Fatal("expiry repeated after next scan", err, w.Dropped(), c.spool.items)
			}
		})
	}
}

func TestExpiryReviewWrappedExpiryCancellationAndRetry(t *testing.T) {
	want := []Event{{EventID: "expired"}, {EventID: "fresh-1"}, {EventID: "fresh-2"}}
	wrapped := fmt.Errorf("sink wrapper: %w", ErrEventExpired)
	t.Run("process", func(t *testing.T) {
		m, _ := NewScopedProcessMonitor(ProcessConfig{RootPIDs: []int{10}})
		m.snapshot = func(context.Context) (map[string]processState, error) { return map[string]processState{}, nil }
		m.pending = append([]Event(nil), want...)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		calls := 0
		var diagnostics []error
		m.poll(ctx, func(e Event) error { calls++; cancel(); return wrapped }, func(err error) { diagnostics = append(diagnostics, err) })
		if calls != 1 || m.Dropped() != 1 || !reflect.DeepEqual(m.pending, want[1:]) || len(diagnostics) != 1 || !errors.Is(diagnostics[0], ErrEventExpired) {
			t.Fatal("wrapped expiry or cancellation lost tail", calls, m.Dropped(), m.pending, diagnostics)
		}
		m.poll(context.Background(), func(Event) error { return ErrQueueFull }, nil)
		if m.Dropped() != 1 || !reflect.DeepEqual(m.pending, want[1:]) {
			t.Fatal("transient rejection discarded non-expired tail", m.Dropped(), m.pending)
		}
	})
	t.Run("watcher", func(t *testing.T) {
		w, _ := fixtureWatcher(t, true)
		w.pending = append([]Event(nil), want...)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		calls := 0
		w.report = func(e Event) error { calls++; cancel(); return wrapped }
		_, err := w.scan(ctx, fixtureOpen)
		if calls != 1 || w.Dropped() != 1 || !reflect.DeepEqual(w.pending, want[1:]) || !errors.Is(err, ErrEventExpired) || !errors.Is(err, context.Canceled) || errors.Is(err, ErrWatchPendingFull) {
			t.Fatal("wrapped expiry/cancellation diagnostics or tail incorrect", calls, w.Dropped(), w.pending, err)
		}
		w.report = func(Event) error { return ErrQueueFull }
		_, err = w.scan(context.Background(), fixtureOpen)
		if !errors.Is(err, ErrQueueFull) || w.Dropped() != 1 || !reflect.DeepEqual(w.pending, want[1:]) {
			t.Fatal("transient rejection discarded non-expired tail", w.Dropped(), w.pending, err)
		}
	})
}
