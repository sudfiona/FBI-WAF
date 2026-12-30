package probe

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"
)

func proc(parent, start, euid string) processState {
	return processState{name: "worker", ppid: parent, startTime: start, uid: "1000", euid: euid}
}

func TestProcessScopeDefaultsAndValidation(t *testing.T) {
	m := NewProcessMonitor()
	m.snapshot = func(context.Context) (map[string]processState, error) {
		t.Fatal("disabled monitor read process table")
		return nil, nil
	}
	events, err := m.Scan(context.Background())
	if err != nil || len(events) != 0 {
		t.Fatal(events, err)
	}
	for _, roots := range [][]int{{0}, {1}, {-1}, make([]int, 65)} {
		if _, err := NewScopedProcessMonitor(ProcessConfig{RootPIDs: roots}); err == nil {
			t.Fatal("accepted", roots)
		}
	}
}

func TestProcessScopeAncestryAndRootReuse(t *testing.T) {
	m, _ := NewScopedProcessMonitor(ProcessConfig{RootPIDs: []int{10}})
	current := map[string]processState{"10": proc("1", "100", "1000"), "20": proc("10", "101", "1000"), "30": proc("20", "102", "1000"), "40": proc("1", "103", "0"), "50": proc("10", "90", "0")}
	got := m.scoped(current)
	if len(got) != 3 || got["30"].startTime != "102" {
		t.Fatal(got)
	}
	delete(current, "10")
	if got = m.scoped(current); len(got) != 0 {
		t.Fatal("missing root retained descendants", got)
	}
	current["10"] = proc("1", "200", "1000")
	current["60"] = proc("10", "201", "0")
	if got = m.scoped(current); len(got) != 0 {
		t.Fatal("root PID reuse reactivated scope", got)
	}
}

func TestProcessRootMissingAtFirstSnapshotNeverBindsLater(t *testing.T) {
	m, _ := NewScopedProcessMonitor(ProcessConfig{RootPIDs: []int{10}})
	current := map[string]processState{}
	m.snapshot = func(context.Context) (map[string]processState, error) { return current, nil }

	// The configured Web worker is absent at startup. A later process reusing
	// that PID must not silently become an observed root.
	if events, err := m.Scan(context.Background()); err != nil || len(events) != 0 {
		t.Fatalf("initial absent-root baseline: events=%+v err=%v", events, err)
	}
	current = map[string]processState{
		"10": proc("1", "200", "1000"),
		"20": proc("10", "201", "1000"),
	}
	events, err := m.Scan(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 0 {
		t.Fatalf("late PID reuse expanded HIPS scope: %+v", events)
	}
	if got := m.scoped(current); len(got) != 0 {
		t.Fatalf("late PID reuse became an observed root: %+v", got)
	}
}

func TestProcessUnboundRootDoesNotDisableOtherRoots(t *testing.T) {
	for _, unavailable := range []string{"missing", "empty-start-time"} {
		t.Run(unavailable, func(t *testing.T) {
			m, _ := NewScopedProcessMonitor(ProcessConfig{RootPIDs: []int{10, 30}})
			current := map[string]processState{"30": proc("1", "100", "1000")}
			if unavailable == "empty-start-time" {
				current["10"] = proc("1", "", "1000")
			}
			m.snapshot = func(context.Context) (map[string]processState, error) { return current, nil }
			if events, err := m.Scan(context.Background()); err != nil || len(events) != 0 {
				t.Fatalf("initial baseline: events=%+v err=%v", events, err)
			}
			current["10"] = proc("1", "200", "1000")
			current["20"] = proc("10", "201", "1000")
			current["40"] = proc("30", "202", "1000")
			events, err := m.Scan(context.Background())
			if err != nil || len(events) != 1 || events[0].AppPID != "40" {
				t.Fatalf("only initially bound root may expand: events=%+v err=%v", events, err)
			}
		})
	}
}

func TestProcessFailedFirstSnapshotDoesNotConsumeRootBinding(t *testing.T) {
	m, _ := NewScopedProcessMonitor(ProcessConfig{RootPIDs: []int{10}})
	snapshotErr := errors.New("snapshot unavailable")
	current := map[string]processState{}
	m.snapshot = func(context.Context) (map[string]processState, error) { return current, snapshotErr }
	if _, err := m.Scan(context.Background()); !errors.Is(err, snapshotErr) {
		t.Fatal("missing snapshot error", err)
	}
	snapshotErr = nil
	current["10"] = proc("1", "100", "1000")
	if events, err := m.Scan(context.Background()); err != nil || len(events) != 0 {
		t.Fatalf("first successful baseline: events=%+v err=%v", events, err)
	}
	current["20"] = proc("10", "101", "1000")
	if events, err := m.Scan(context.Background()); err != nil || len(events) != 1 || events[0].AppPID != "20" {
		t.Fatalf("root did not bind after snapshot recovery: events=%+v err=%v", events, err)
	}
}

func TestProcessEventsReuseAndObservation(t *testing.T) {
	before := map[string]processState{"10": proc("1", "100", "1000"), "20": proc("10", "101", "1000")}
	after := map[string]processState{"10": proc("1", "100", "1000"), "20": proc("10", "102", "1000"), "30": proc("10", "103", "0")}
	events := processEvents(before, after)
	if len(events) != 2 || events[0].EventType != "process_start" || events[1].EventType != "privilege_escalate" {
		t.Fatal(events)
	}
	for _, e := range events {
		if e.EventID == "" || e.TraceID == "" || e.OccurredAt <= 0 || !e.IsMirrorTraffic || e.ClientIP != "" || e.ActionBlocked {
			t.Fatal(e)
		}
	}
}

func TestProcessRetryIdentitySurvivesSnapshotFailure(t *testing.T) {
	m, _ := NewScopedProcessMonitor(ProcessConfig{RootPIDs: []int{10}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	m.snapshot = func(context.Context) (map[string]processState, error) {
		calls++
		if calls == 3 {
			return nil, errors.New("temporary snapshot failure")
		}
		current := map[string]processState{"10": proc("1", "100", "1000")}
		if calls >= 2 {
			current["20"] = proc("10", "101", "1000")
		}
		return current, nil
	}
	// Establish baseline before Run's immediate scan.
	if _, err := m.Scan(ctx); err != nil {
		t.Fatal(err)
	}
	var attempts []Event
	failures := 0
	err := m.Run(ctx, time.Second, func(e Event) error {
		attempts = append(attempts, e)
		if len(attempts) == 1 {
			return errors.New("sink unavailable")
		}
		cancel()
		return nil
	}, func(error) { failures++ })
	if !errors.Is(err, context.Canceled) || failures != 2 || len(attempts) != 2 || !reflect.DeepEqual(attempts[0], attempts[1]) {
		t.Fatal(err, failures, attempts)
	}
}

func TestProcessPendingQueueBound(t *testing.T) {
	m, _ := NewScopedProcessMonitor(ProcessConfig{RootPIDs: []int{10}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m.pending = make([]Event, 4100)
	m.snapshot = func(context.Context) (map[string]processState, error) { return map[string]processState{}, nil }
	_ = m.Run(ctx, time.Second, func(Event) error { cancel(); return errors.New("sink unavailable") }, nil)
	if len(m.pending) != 4096 || m.Dropped() != 4 {
		t.Fatal(len(m.pending), m.Dropped())
	}
}
