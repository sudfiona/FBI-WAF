package probe

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestReportExpiredClassification(t *testing.T) {
	for _, retention := range []time.Duration{0, time.Minute} {
		c := &Client{cfg: Config{Retention: retention, MaxEventBytes: 8192}, queue: make(chan packet, 1)}
		e := validEvent()
		e.OccurredAt = time.Now().Add(-2 * time.Hour).Unix()
		if err := c.Report(e); !errors.Is(err, ErrEventExpired) {
			t.Fatal("past event lacks permanent expiry classification", err)
		}
		e.OccurredAt = time.Now().Add(2 * time.Hour).Unix()
		if err := c.Report(e); err == nil || errors.Is(err, ErrEventExpired) {
			t.Fatal("future timestamp was treated as permanently expired", err)
		}
		e.OccurredAt = time.Now().Unix()
		if err := c.Report(e); err != nil || c.Stats().Queued != 1 {
			t.Fatal("valid new event was not queued", err)
		}
	}
}

func TestProcessExpiryThenTransientRetainsOnlyTail(t *testing.T) {
	m, _ := NewScopedProcessMonitor(ProcessConfig{RootPIDs: []int{10}})
	m.snapshot = func(context.Context) (map[string]processState, error) {
		return map[string]processState{"10": proc("1", "100", "1000")}, nil
	}
	m.pending = []Event{{EventID: "expired"}, {EventID: "retry"}, {EventID: "tail"}}
	var failures []error
	m.poll(context.Background(), func(e Event) error {
		if e.EventID == "expired" {
			return fmt.Errorf("wrapped: %w", ErrEventExpired)
		}
		return ErrQueueFull
	}, func(err error) { failures = append(failures, err) })
	if m.Dropped() != 1 || len(m.pending) != 2 || m.pending[0].EventID != "retry" || m.pending[1].EventID != "tail" || len(failures) != 2 || !errors.Is(failures[0], ErrEventExpired) || !errors.Is(failures[1], ErrQueueFull) {
		t.Fatal(m.Dropped(), m.pending, failures)
	}
}

func TestWatcherExpiryDiagnosticsDistinctFromOverflow(t *testing.T) {
	for _, transient := range []bool{false, true} {
		w, _ := fixtureWatcher(t, true)
		w.pending = []Event{{EventID: "expired"}, {EventID: "retry"}, {EventID: "tail"}}
		calls := 0
		w.report = func(e Event) error {
			calls++
			if e.EventID == "expired" {
				return fmt.Errorf("wrapped: %w", ErrEventExpired)
			}
			if transient {
				return ErrQueueFull
			}
			return nil
		}
		_, err := w.scan(context.Background(), fixtureOpen)
		if !errors.Is(err, ErrEventExpired) || errors.Is(err, ErrWatchPendingFull) || w.Dropped() != 1 {
			t.Fatal("expiry confused with queue overflow", err, w.Dropped())
		}
		if transient {
			if !errors.Is(err, ErrQueueFull) || calls != 2 || len(w.pending) != 2 || w.pending[0].EventID != "retry" {
				t.Fatal("transient diagnostic or tail lost", err, calls, w.pending)
			}
		} else if calls != 3 || len(w.pending) != 0 {
			t.Fatal("new events stalled after expiry", calls, w.pending)
		}
	}
}
