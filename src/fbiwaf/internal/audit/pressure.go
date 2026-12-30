package audit

// ShrinkBuffers releases older retained events and reduces background write
// load under memory pressure. Cumulative counters are never reset.
func (l *Logger) ShrinkBuffers() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	capacity := l.maxKeep / 2
	if capacity < 1 {
		capacity = 1
	}
	keep := l.size
	if keep > capacity {
		keep = capacity
	}
	ring := make([]Event, capacity)
	for i := 0; i < keep; i++ {
		idx := (l.head - keep + i + l.maxKeep) % l.maxKeep
		ring[i] = l.ring[idx]
	}
	removed := l.size - keep
	l.ring, l.size, l.maxKeep, l.head = ring, keep, capacity, keep%capacity
	if l.ratePerSec <= 0 {
		l.ratePerSec = 200
	} else if l.ratePerSec > 1 {
		l.ratePerSec /= 2
	}
	return removed
}
