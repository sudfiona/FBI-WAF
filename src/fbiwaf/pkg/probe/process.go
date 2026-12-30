package probe

import (
	"context"
	"errors"
	"sort"
	"strconv"
	"time"
)

// ProcessConfig explicitly limits process observation to Web-service roots and
// their current descendants. Empty roots disable collection, never select all.
type ProcessConfig struct{ RootPIDs []int }

type processState struct{ name, ppid, uid, euid, startTime string }

// ProcessMonitor is a single-owner, observation-only process polling monitor.
// Polling can miss short-lived processes; it is not a syscall audit stream.
type ProcessMonitor struct {
	previous    map[string]processState
	roots       map[string]string
	pending     []Event
	initialized bool
	dropped     uint64
	snapshot    func(context.Context) (map[string]processState, error)
}

// NewProcessMonitor preserves the legacy API with safe, disabled defaults.
func NewProcessMonitor() *ProcessMonitor {
	m, _ := NewScopedProcessMonitor(ProcessConfig{})
	return m
}

func NewScopedProcessMonitor(c ProcessConfig) (*ProcessMonitor, error) {
	if len(c.RootPIDs) > 64 {
		return nil, errors.New("probe: at most 64 Web root PIDs are allowed")
	}
	m := &ProcessMonitor{previous: make(map[string]processState), roots: make(map[string]string), snapshot: processSnapshot}
	for _, pid := range c.RootPIDs {
		if pid <= 1 {
			return nil, errors.New("probe: Web root PID must be greater than 1")
		}
		m.roots[strconv.Itoa(pid)] = ""
	}
	return m, nil
}

func (m *ProcessMonitor) Scan(ctx context.Context) ([]Event, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(m.roots) == 0 {
		return nil, nil
	}
	current, err := m.snapshot(ctx)
	if err != nil {
		return nil, err
	}
	next := m.scoped(current)
	events := append([]Event(nil), m.pending...)
	if m.initialized {
		events = append(events, processEvents(m.previous, next)...)
	}
	m.previous, m.initialized, m.pending = next, true, nil
	return events, nil
}

func (m *ProcessMonitor) scoped(current map[string]processState) map[string]processState {
	selected := make(map[string]processState)
	for pid, pinned := range m.roots {
		state, ok := current[pid]
		if !ok || state.startTime == "" {
			// Roots can bind only in the first successful snapshot. Retire an
			// unavailable root rather than adopting a later reuse of its PID.
			if pinned == "" {
				delete(m.roots, pid)
			}
			continue
		}
		if pinned == "" {
			m.roots[pid] = state.startTime
			pinned = state.startTime
		}
		if state.startTime == pinned {
			selected[pid] = state
		}
	}
	// Resolve the complete ancestry independent of /proc enumeration order.
	children := make(map[string][]string)
	for pid, state := range current {
		children[state.ppid] = append(children[state.ppid], pid)
	}
	queue := make([]string, 0, len(selected))
	for pid := range selected {
		queue = append(queue, pid)
	}
	for i := 0; i < len(queue); i++ {
		for _, pid := range children[queue[i]] {
			state := current[pid]
			if _, ok := selected[pid]; ok {
				continue
			}
			parent := selected[state.ppid]
			// A parent cannot be younger than its child (PID reuse / torn snapshot).
			childStart, err1 := strconv.ParseUint(state.startTime, 10, 64)
			parentStart, err2 := strconv.ParseUint(parent.startTime, 10, 64)
			if err1 != nil || err2 != nil || childStart < parentStart {
				continue
			}
			selected[pid] = state
			queue = append(queue, pid)
		}
	}
	return selected
}

func processEvents(previous, current map[string]processState) []Event {
	var events []Event
	pids := make([]string, 0, len(current))
	for pid := range current {
		pids = append(pids, pid)
	}
	sort.Strings(pids)
	for _, pid := range pids {
		state := current[pid]
		old, had := previous[pid]
		risk, typ, statement := Medium, "process_start", ""
		if !had || old.startTime != state.startTime {
			if state.euid == "0" {
				parent, ok := current[state.ppid]
				if prior, exists := previous[state.ppid]; exists && ok && prior.startTime == parent.startTime {
					parent = prior
				}
				if ok && parent.euid != "0" {
					risk, typ = High, "privilege_escalate"
				}
			}
		} else if old.euid != "0" && state.euid == "0" {
			risk, typ, statement = High, "privilege_escalate", "uid-transition="+old.euid+">0"
		} else {
			continue
		}
		events = append(events, Event{EventID: newTrace("hips-evt-"), TraceID: newTrace("hips-"), OccurredAt: time.Now().Unix(), AppPID: pid, Runtime: "linux", ProcessName: state.name, RiskLevel: risk, EventType: typ, Path: "process-metadata", Statement: statement, IsMirrorTraffic: true})
	}
	return events
}

func (m *ProcessMonitor) Dropped() uint64 { return m.dropped }

func (m *ProcessMonitor) poll(ctx context.Context, report func(Event) error, onError func(error)) {
	events, err := m.Scan(ctx)
	if err != nil {
		// A failed snapshot must not advance the baseline, but must not stall
		// delivery of events already observed inside the approved Web scope.
		events = append([]Event(nil), m.pending...)
		m.pending = nil
		if onError != nil {
			onError(err)
		}
	}
	for i, event := range events {
		if ctx.Err() != nil {
			m.retainPending(events[i:])
			return
		}
		if err := report(event); err != nil {
			if errors.Is(err, ErrEventExpired) {
				m.dropped++
				if onError != nil {
					onError(err)
				}
				continue
			}
			m.retainPending(events[i:])
			if onError != nil {
				onError(err)
			}
			return
		}
	}
}

func (m *ProcessMonitor) retainPending(events []Event) {
	if len(events) > 4096 {
		m.dropped += uint64(len(events) - 4096)
		events = events[:4096]
	}
	m.pending = append(m.pending[:0], events...)
}

func (m *ProcessMonitor) Run(ctx context.Context, interval time.Duration, report func(Event) error, onError func(error)) error {
	if interval < time.Second {
		interval = 10 * time.Second
	}
	m.poll(ctx, report, onError)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			m.poll(ctx, report, onError)
		}
	}
}
