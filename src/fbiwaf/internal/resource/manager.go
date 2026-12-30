// Package resource samples real host counters and applies bounded pressure hooks.
package resource

import (
	"context"
	"sync"
	"time"
)

type Sample struct {
	CPUPercent    float64 `json:"cpu_percent"`
	MemoryPercent float64 `json:"memory_percent"`
	CPUValid      bool    `json:"cpu_valid"`
	MemoryValid   bool    `json:"memory_valid"`
	Source        string  `json:"source"`
}
type Sampler interface {
	Sample(context.Context) (Sample, error)
}
type Hooks struct {
	SetCPUDegraded func(bool)
	ShrinkEvidence func() int
	ShrinkLogs     func() int
}
type Stats struct {
	Last            Sample `json:"last"`
	Samples         uint64 `json:"samples"`
	SampleErrors    uint64 `json:"sample_errors"`
	ResourceDegrade uint64 `json:"resource_degrade"`
	MemoryPressure  uint64 `json:"memory_pressure"`
	EvidenceEvicted uint64 `json:"evidence_evicted"`
	LogsEvicted     uint64 `json:"logs_evicted"`
	CPUDegraded     bool   `json:"cpu_degraded"`
}
type Manager struct {
	mu             sync.Mutex
	sampler        Sampler
	hooks          Hooks
	now            func() time.Time
	highSince      time.Time
	highTracking   bool
	previousMemory float64
	hasMemory      bool
	stats          Stats
}

func New(s Sampler, hooks Hooks, now func() time.Time) *Manager {
	if now == nil {
		now = time.Now
	}
	return &Manager{sampler: s, hooks: hooks, now: now}
}

// Step permits deterministic tests and never interprets unavailable CPU as zero.
func (m *Manager) Step(ctx context.Context) {
	s, err := m.sampler.Sample(ctx)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stats.Samples++
	m.stats.Last = s
	if err != nil {
		m.stats.SampleErrors++
		m.highTracking = false
		m.hasMemory = false
		return
	}
	degraded := m.stats.CPUDegraded
	if s.CPUValid {
		if s.CPUPercent > 85 {
			if !m.highTracking {
				m.highSince = m.now()
				m.highTracking = true
			}
			if m.now().Sub(m.highSince) >= 30*time.Second {
				degraded = true
			}
		} else {
			m.highTracking = false
			degraded = false
		}
	} else {
		m.highTracking = false
	}
	if degraded != m.stats.CPUDegraded {
		m.stats.CPUDegraded = degraded
		if degraded {
			m.stats.ResourceDegrade++
		}
		if m.hooks.SetCPUDegraded != nil {
			m.hooks.SetCPUDegraded(degraded)
		}
	}
	if s.MemoryValid {
		if m.hasMemory && s.MemoryPercent > 80 && s.MemoryPercent > m.previousMemory {
			m.stats.MemoryPressure++
			if m.hooks.ShrinkEvidence != nil {
				m.stats.EvidenceEvicted += uint64(max(0, m.hooks.ShrinkEvidence()))
			}
			if m.hooks.ShrinkLogs != nil {
				m.stats.LogsEvicted += uint64(max(0, m.hooks.ShrinkLogs()))
			}
		}
		m.previousMemory = s.MemoryPercent
		m.hasMemory = true
	} else {
		m.hasMemory = false
	}
}
func (m *Manager) Stats() Stats { m.mu.Lock(); defer m.mu.Unlock(); return m.stats }
func (m *Manager) Run(ctx context.Context, every time.Duration) {
	if every <= 0 {
		every = time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	m.Step(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.Step(ctx)
		}
	}
}
