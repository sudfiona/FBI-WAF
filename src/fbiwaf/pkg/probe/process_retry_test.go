package probe

import (
	"context"
	"errors"
	"reflect"
	"testing"
)

func TestProcessPollRetriesDuringSnapshotFailure(t *testing.T) {
	m, _ := NewScopedProcessMonitor(ProcessConfig{RootPIDs: []int{10}})
	ctx := context.Background()
	current := map[string]processState{"10": proc("1", "100", "1000")}
	var snapshotErr error
	m.snapshot = func(context.Context) (map[string]processState, error) { return current, snapshotErr }
	if _, err := m.Scan(ctx); err != nil {
		t.Fatal(err)
	}
	current["20"] = proc("10", "101", "1000")
	current["99"] = proc("1", "102", "0") // Never report unrelated processes.
	var attempts []Event
	sinkErr := errors.New("sink unavailable")
	report := func(e Event) error { attempts = append(attempts, e); return sinkErr }
	var failures []error
	onError := func(err error) { failures = append(failures, err) }
	m.poll(ctx, report, onError)
	if len(attempts) != 1 || len(m.pending) != 1 || attempts[0].AppPID != "20" {
		t.Fatalf("initial failure: attempts=%+v pending=%+v", attempts, m.pending)
	}
	want := attempts[0]
	snapshotErr = errors.New("proc unavailable")
	m.poll(ctx, report, onError)
	if len(attempts) != 2 || !reflect.DeepEqual(attempts[1], want) || len(m.pending) != 1 {
		t.Fatalf("snapshot failure stalled or changed retry: attempts=%+v pending=%+v", attempts, m.pending)
	}
	sinkErr = nil
	m.poll(ctx, report, onError)
	if len(attempts) != 3 || !reflect.DeepEqual(attempts[2], want) || len(m.pending) != 0 {
		t.Fatalf("recovery did not acknowledge original event: %+v pending=%+v", attempts, m.pending)
	}
	if len(failures) != 4 || !errors.Is(failures[1], snapshotErr) || !errors.Is(failures[3], snapshotErr) {
		t.Fatalf("scan/report diagnostics lost: %v", failures)
	}
	if len(m.previous) != 2 || m.previous["20"].startTime != "101" {
		t.Fatal("failed scan changed baseline", m.previous)
	}
	snapshotErr = nil
	m.poll(ctx, report, onError)
	if len(attempts) != 3 {
		t.Fatal("recovered scan duplicated event", attempts)
	}
}

func TestProcessPollCancellationRetainsUnattempted(t *testing.T) {
	for _, failScan := range []bool{false, true} {
		for _, cancelBefore := range []bool{false, true} {
			t.Run(stringBool(failScan)+"/"+stringBool(cancelBefore), func(t *testing.T) {
				m, _ := NewScopedProcessMonitor(ProcessConfig{RootPIDs: []int{10}})
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				want := []Event{{EventID: "original-1", AppPID: "20"}, {EventID: "original-2", AppPID: "30"}}
				m.pending = append([]Event(nil), want...)
				m.snapshot = func(context.Context) (map[string]processState, error) {
					if cancelBefore {
						cancel()
					}
					if failScan {
						return nil, errors.New("snapshot unavailable")
					}
					return map[string]processState{"10": proc("1", "100", "1000")}, nil
				}
				calls := 0
				m.poll(ctx, func(e Event) error {
					calls++
					if !reflect.DeepEqual(e, want[0]) {
						t.Fatal("event identity changed", e)
					}
					cancel()
					return nil
				}, nil)
				if cancelBefore {
					if calls != 0 || !reflect.DeepEqual(m.pending, want) {
						t.Fatal("cancelled poll dispatched or lost events", calls, m.pending)
					}
				} else if calls != 1 || !reflect.DeepEqual(m.pending, want[1:]) {
					t.Fatal("cancellation lost unattempted tail", calls, m.pending)
				}
			})
		}
	}
}

func TestProcessPollFailedSnapshotQueueBound(t *testing.T) {
	m, _ := NewScopedProcessMonitor(ProcessConfig{RootPIDs: []int{10}})
	m.pending = make([]Event, 4100)
	for i := range m.pending {
		m.pending[i].OccurredAt = int64(i)
	}
	m.snapshot = func(context.Context) (map[string]processState, error) { return nil, errors.New("proc unavailable") }
	m.poll(context.Background(), func(Event) error { return errors.New("sink unavailable") }, nil)
	if len(m.pending) != 4096 || m.Dropped() != 4 || m.pending[0].OccurredAt != 0 || m.pending[4095].OccurredAt != 4095 {
		t.Fatal("bounded oldest-first retry violated", len(m.pending), m.Dropped())
	}
}

func stringBool(v bool) string {
	if v {
		return "true"
	}
	return "false"
}
