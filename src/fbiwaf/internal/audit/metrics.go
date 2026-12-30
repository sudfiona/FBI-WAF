package audit

import (
	"sort"
	"strings"
	"time"
)

// ObservationSnapshot is bounded by the configured audit ring and never reads disk.
// Disk queue loss and writer sampling do not remove these in-memory observations.
type ObservationSnapshot struct {
	Events   []Event
	Capacity int
	Evicted  int64
	Omitted  int
}

func (l *Logger) Observations(limit int) ObservationSnapshot {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := l.size
	if limit > 0 && limit < n {
		n = limit
	}
	s := ObservationSnapshot{Events: make([]Event, 0, n), Capacity: l.maxKeep, Evicted: l.ringEvicted, Omitted: l.size - n}
	for i := 0; i < n; i++ {
		s.Events = append(s.Events, l.ring[(l.head-1-i+l.maxKeep)%l.maxKeep])
	}
	return s
}

// EventMetrics describes observed audit records, not all requests in a cluster.
// Nil QPS/quantiles mean no observation, never an invented zero measurement.
type EventMetrics struct {
	Total          int      `json:"total"`
	Excluded       int      `json:"excluded_events"`
	Blocked        int      `json:"blocked"`
	Observed       int      `json:"observed"`
	Passed         int      `json:"passed"`
	LatencySamples int      `json:"latency_samples"`
	QPS            *float64 `json:"qps"`
	P50            *int64   `json:"latency_p50_ms"`
	P95            *int64   `json:"latency_p95_ms"`
	P99            *int64   `json:"latency_p99_ms"`
}

// SummarizeEvents uses nearest-rank quantiles: sorted[ceil(p*n)-1].
// Latency is produced by time.Since(requestStart).Milliseconds(); zero is valid.
// Only explicit request records count as traffic; unmarked legacy records are
// conservatively excluded. Latency also requires an explicit availability flag.
func SummarizeEvents(events []Event, seconds float64) EventMetrics {
	m := EventMetrics{}
	lat := make([]int64, 0, len(events))
	for _, ev := range events {
		if !ev.IsRequest() {
			m.Excluded++
			continue
		}
		m.Total++
		switch strings.ToLower(ev.Action) {
		case "deny", "block", "drop":
			m.Blocked++
		default:
			if ev.RawBlock {
				m.Blocked++
			} else if strings.EqualFold(ev.Action, "logonly") || strings.EqualFold(ev.Action, "observe") {
				m.Observed++
			} else {
				m.Passed++
			}
		}
		if ev.LatencyAvailable && ev.Latency >= 0 {
			lat = append(lat, ev.Latency)
		}
	}
	m.LatencySamples = len(lat)
	if m.Total > 0 && seconds > 0 {
		qps := float64(m.Total) / seconds
		m.QPS = &qps
	}
	if len(lat) > 0 {
		sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
		p50, p95, p99 := lat[(len(lat)*50+99)/100-1], lat[(len(lat)*95+99)/100-1], lat[(len(lat)*99+99)/100-1]
		m.P50, m.P95, m.P99 = &p50, &p95, &p99
	}
	return m
}

type RollingMetrics struct {
	EventMetrics
	Coverage map[string]any `json:"coverage"`
}

// Metrics computes a bounded [now-window, now) event-start-time window. Ring
// overflow is disclosed; the result is an observed rate, not extrapolated traffic.
func (l *Logger) Metrics(now time.Time, window time.Duration) RollingMetrics {
	s := l.Observations(0)
	start := now.Add(-window)
	selected := make([]Event, 0, len(s.Events))
	for _, ev := range s.Events {
		if window > 0 && !ev.Time.Before(start) && ev.Time.Before(now) {
			selected = append(selected, ev)
		}
	}
	m := SummarizeEvents(selected, window.Seconds())
	return RollingMetrics{EventMetrics: m, Coverage: map[string]any{
		"source": "in_memory_audit_ring", "scope": "local_process", "cluster_supported": false,
		"window_start": start, "window_end": now, "window_seconds": window.Seconds(), "boundary": "[start,end)",
		"time_basis": "request_start", "qps_scope": "retained_request_events_per_window_second", "latency_unit": "ms", "quantile_method": "nearest_rank",
		"traffic_filter": "kind=request", "legacy_unmarked": "excluded", "latency_requires_available": true,
		"ring_capacity": s.Capacity, "ring_evicted_lifetime": s.Evicted, "possibly_truncated": s.Evicted > 0,
		"window_events": m.Total, "window_audit_events": len(selected), "excluded_events": m.Excluded, "memory_sampled": false, "disk_queue_dropped_lifetime": l.Dropped(), "disk_rate_skipped_lifetime": l.RateSkipped(), "disk_failures": l.DiskFailures(),
	}}
}
