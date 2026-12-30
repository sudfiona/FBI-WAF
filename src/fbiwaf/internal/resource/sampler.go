package resource

import (
	"context"
	"sync"
)

type HostSampler struct {
	mu          sync.Mutex
	total, idle uint64
	initialized bool
}

func NewHostSampler() *HostSampler { return &HostSampler{} }
func (s *HostSampler) Sample(ctx context.Context) (Sample, error) {
	if err := ctx.Err(); err != nil {
		return Sample{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	total, idle, memory, source, err := hostCounters()
	if err != nil {
		return Sample{Source: source}, err
	}
	out := Sample{MemoryPercent: memory, MemoryValid: true, Source: source}
	if s.initialized && total > s.total && idle >= s.idle && idle-s.idle <= total-s.total {
		out.CPUValid = true
		out.CPUPercent = 100 * (1 - float64(idle-s.idle)/float64(total-s.total))
	}
	s.total = total
	s.idle = idle
	s.initialized = true
	return out, nil
}
