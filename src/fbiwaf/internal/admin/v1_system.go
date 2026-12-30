package admin

import (
	"net/http"
	"os"
	"runtime"
	"sort"
	"strings"
	"time"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
)

// v1SystemHealth reports process-local health. It does not claim cluster health
// or infer readiness from the presence of a listener alone.
func (s *Server) v1SystemHealth(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, http.MethodGet) {
		return
	}
	cfg := s.rt.Config()
	engine := s.rt.Engine()
	var diskFailures int64
	if lg := s.rt.Log(); lg != nil {
		diskFailures = lg.DiskFailures()
	}
	status := "ok"
	if cfg == nil || engine == nil || s.rt.Log() == nil || diskFailures > 0 {
		status = "degraded"
	}
	data := map[string]any{
		"status": status, "scope": "local_process", "version": config.Version,
		"uptime_s": int64(time.Since(startedAt).Seconds()), "goroutines": runtime.NumGoroutine(),
		"rules_available": engine != nil, "audit_disk_failures": diskFailures,
		"fusion_available": s.fusionCenter() != nil,
	}
	if engine != nil {
		data["rules"] = engine.Stats()
	}
	if er, ok := s.rt.(interface{ DecisionEvidenceHealth() map[string]any }); ok {
		health := er.DecisionEvidenceHealth()
		data["evidence"] = health
		if health["configured"] == true && health["healthy"] != true {
			data["status"] = "degraded"
		}
	}
	if drain, ok := s.rt.(interface {
		Draining() bool
		InFlight() int64
	}); ok {
		data["draining"], data["in_flight"] = drain.Draining(), drain.InFlight()
		if drain.Draining() {
			data["status"] = "draining"
		}
	}
	v1JSON(w, 200, "ok", data)
}

// This product is self-hosted and has no paid-license service. Report that
// explicitly rather than inventing a commercial entitlement or capability.
func (s *Server) v1SystemLicense(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, http.MethodGet) {
		return
	}
	cfg := s.rt.Config()
	capabilities := map[string]bool{
		"reverse_proxy": cfg != nil,
		"rule_engine":   s.rt.Engine() != nil,
		"fusion":        s.fusionCenter() != nil,
		"rasp":          s.fusionCenter() != nil,
		"hips":          s.fusionCenter() != nil,
		"cluster":       false,
	}
	v1JSON(w, 200, "ok", map[string]any{
		"licensing":    map[string]any{"model": "self_hosted", "commercial_license_required": false, "entitlement": "not_applicable"},
		"capabilities": capabilities,
	})
}

func (s *Server) v1Timeseries(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, http.MethodGet) {
		return
	}
	window, err := v1QueryInt(r, "window", 500)
	if err != nil || window < 1 || window > 5000 {
		v1Error(w, 400, "window must be 1-5000")
		return
	}
	seconds, err := v1QueryInt(r, "bucket_seconds", 60)
	if err != nil || seconds < 1 || seconds > 86400 {
		v1Error(w, 400, "bucket_seconds must be 1-86400")
		return
	}
	lg := s.rt.Log()
	if lg == nil {
		v1Error(w, 503, "audit logger unavailable")
		return
	}
	snapshot := lg.Observations(int(window))
	events := make([]audit.Event, 0, len(snapshot.Events))
	for _, ev := range snapshot.Events {
		if ev.IsRequest() {
			events = append(events, ev)
		}
	}
	type bucket struct {
		At     int64         `json:"at"`
		Total  int           `json:"total"`
		Events []audit.Event `json:"-"`
	}
	byTime := map[int64]*bucket{}
	for _, ev := range events {
		stamp := ev.Time.Unix()
		start := stamp - stamp%seconds
		b := byTime[start]
		if b == nil {
			b = &bucket{At: start}
			byTime[start] = b
		}
		b.Total++
		b.Events = append(b.Events, ev)
	}
	times := make([]int64, 0, len(byTime))
	for at := range byTime {
		times = append(times, at)
	}
	sort.Slice(times, func(i, j int) bool { return times[i] < times[j] })
	rows := make([]map[string]any, 0, len(times))
	for _, at := range times {
		b := byTime[at]
		metrics := audit.SummarizeEvents(b.Events, float64(seconds))
		blockRate := float64(0)
		if b.Total > 0 {
			blockRate = float64(metrics.Blocked) / float64(b.Total)
		}
		rows = append(rows, map[string]any{"at": b.At, "total": metrics.Total, "blocked": metrics.Blocked, "observed": metrics.Observed, "passed": metrics.Passed, "block_rate": blockRate, "qps": metrics.QPS, "latency_p50_ms": metrics.P50, "latency_p95_ms": metrics.P95, "latency_p99_ms": metrics.P99, "latency_samples": metrics.LatencySamples})
	}
	allTotal, allBlocked, allPassed := lg.Stats()
	var oldest, newest any
	for _, ev := range events {
		if oldest == nil || ev.Time.Before(oldest.(time.Time)) {
			oldest = ev.Time
		}
		if newest == nil || ev.Time.After(newest.(time.Time)) {
			newest = ev.Time
		}
	}
	v1JSON(w, 200, "ok", map[string]any{
		"series":         rows,
		"observation":    map[string]any{"scope": "local_process", "cluster_supported": false, "ring_capacity": snapshot.Capacity, "ring_evicted_lifetime": snapshot.Evicted, "request_omitted_events": snapshot.Omitted, "memory_sampled": false, "disk_queue_dropped_lifetime": lg.Dropped(), "disk_rate_skipped_lifetime": lg.RateSkipped(), "time_basis": "request_start", "bucket_boundary": "[start,start+bucket_seconds)", "quantile_method": "nearest_rank", "latency_unit": "ms", "partial_buckets_possible": true},
		"coverage":       map[string]any{"source": "in_memory_audit_ring", "window_events": len(events), "requested_window": window, "window_limited": snapshot.Omitted > 0 || snapshot.Evicted > 0, "oldest_at": oldest, "newest_at": newest, "empty_buckets_omitted": true, "qps_scope": "retained_request_events_per_bucket_second", "totals_are_lifetime": true, "lifetime_total": allTotal, "lifetime_blocked": allBlocked, "lifetime_passed": allPassed, "disk_failures": lg.DiskFailures(), "latency_p95_scope": "retained_events_only"},
		"bucket_seconds": seconds,
		"classification": map[string]any{"traffic_filter": "kind=request", "legacy_unmarked": "excluded", "latency_requires_available": true, "selected_audit_events": len(snapshot.Events), "excluded_events": len(snapshot.Events) - len(events), "lifetime_totals_scope": "all_audit_events_not_traffic"},
	})
}

func (s *Server) v1Node(w http.ResponseWriter, r *http.Request, rest string) {
	parts := strings.Split(rest, "/")
	if len(parts) != 2 || parts[1] != "drain" || parts[0] == "" {
		v1Error(w, 404, "endpoint not found")
		return
	}
	if !v1Method(w, r, http.MethodPost) {
		return
	}
	var in struct {
		Draining *bool `json:"draining"`
	}
	on := true
	in.Draining = &on
	if r.ContentLength != 0 && !v1Decode(w, r, &in) {
		return
	}
	if in.Draining == nil {
		v1Error(w, 400, "draining is required")
		return
	}
	host, err := os.Hostname()
	if err != nil || parts[0] != host {
		v1Error(w, 404, "local node not found; remote cluster control is unavailable")
		return
	}
	controller, ok := s.rt.(interface {
		SetDraining(bool)
		Draining() bool
		InFlight() int64
	})
	if !ok {
		v1Error(w, 503, "runtime does not support request draining")
		return
	}
	controller.SetDraining(*in.Draining)
	v1JSON(w, 200, "ok", map[string]any{"id": host, "local": true, "draining": controller.Draining(), "in_flight": controller.InFlight(), "cluster_supported": false})
}
