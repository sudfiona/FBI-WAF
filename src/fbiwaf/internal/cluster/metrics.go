package cluster

import (
	"time"

	"fbiwaf/internal/audit"
)

func Collect(log *audit.Logger, now time.Time, window time.Duration) (Metrics, error) {
	if log == nil || window <= 0 {
		return Metrics{}, ErrMetricsUnavailable
	}
	if window > 24*time.Hour {
		return Metrics{}, ErrMetricsUnavailable
	}
	rows := log.Observations(0)
	selected := make([]audit.Event, 0, len(rows.Events))
	for _, e := range rows.Events {
		if e.Time.Before(now) && !e.Time.Before(now.Add(-window)) && e.IsRequest() {
			selected = append(selected, e)
		}
	}
	stats := audit.SummarizeEvents(selected, window.Seconds())
	return Metrics{QPS: stats.QPS, P95: stats.P95, Samples: stats.LatencySamples}, nil
}

var ErrMetricsUnavailable = errMetricsUnavailable{}

type errMetricsUnavailable struct{}

func (errMetricsUnavailable) Error() string { return "metrics unavailable" }
