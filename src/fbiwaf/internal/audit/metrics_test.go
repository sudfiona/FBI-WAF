package audit

import (
	"testing"
	"time"
)

func TestMetricsNearestRankAndEmpty(t *testing.T) {
	if m := SummarizeEvents(nil, 60); m.QPS != nil || m.P95 != nil || m.P50 != nil || m.P99 != nil {
		t.Fatalf("empty = %+v", m)
	}
	events := make([]Event, 100)
	for i := range events {
		events[i] = Event{Kind: KindRequest, LatencyAvailable: true, Latency: int64(100 - i), Action: "pass"}
	}
	m := SummarizeEvents(events, 60)
	if *m.P50 != 50 || *m.P95 != 95 || *m.P99 != 99 || *m.QPS != 100.0/60 {
		t.Fatalf("nearest rank = %+v", m)
	}
	m = SummarizeEvents([]Event{{Kind: KindRequest, LatencyAvailable: true, Latency: -1, Action: "observe", RawBlock: true}}, 60)
	if m.P95 != nil || m.LatencySamples != 0 || m.Blocked != 1 || m.Observed != 0 || m.Passed != 0 {
		t.Fatalf("unavailable/classification = %+v", m)
	}
	m = SummarizeEvents([]Event{{Kind: KindRequest, LatencyAvailable: true, Latency: 0}}, 60)
	if m.P95 == nil || *m.P95 != 0 {
		t.Fatal("measured sub-ms zero lost")
	}
}

func TestMetricsWindowBoundaryAndRingCoverage(t *testing.T) {
	l, err := New(t.TempDir(), 1, 4, false)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	now := time.Unix(1800000060, 0)
	for _, stamp := range []time.Time{now.Add(-61 * time.Second), now.Add(-60 * time.Second), now.Add(-time.Nanosecond), now, now.Add(time.Second)} {
		l.Write(Event{Kind: KindRequest, LatencyAvailable: true, Time: stamp, Latency: 17})
	}
	m := l.Metrics(now, time.Minute)
	if m.Total != 2 || *m.QPS != 2.0/60 || *m.P95 != 17 {
		t.Fatalf("boundary = %+v", m)
	}
	if m.Coverage["ring_evicted_lifetime"] != int64(1) || m.Coverage["possibly_truncated"] != true {
		t.Fatalf("coverage = %+v", m.Coverage)
	}
	s := l.Observations(2)
	if len(s.Events) != 2 || s.Omitted != 2 || s.Evicted != 1 {
		t.Fatalf("snapshot = %+v", s)
	}
	if m := l.Metrics(now.Add(2*time.Minute), time.Minute); m.Total != 0 || m.QPS != nil || m.P95 != nil {
		t.Fatalf("expired = %+v", m)
	}
}

func TestMetricsExcludeSystemManagementAndUnmarkedRecords(t *testing.T) {
	l, err := New(t.TempDir(), 1, 20, false)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	now := time.Unix(1800000060, 0)
	stamp := now.Add(-time.Second)
	// Action and even HTTP-shaped fields cannot establish traffic provenance.
	for _, ev := range []Event{
		{Time: stamp, Action: "pass", Msg: "policy sync"},
		{Time: stamp, Kind: "management", Method: "GET", URI: "/admin", Action: "deny"},
		{Time: stamp, Method: "GET", URI: "/legacy", Action: "pass", Latency: 999},
		{Time: stamp, Kind: "system", Action: "panic", LatencyAvailable: true, Latency: 10000},
	} {
		l.Write(ev)
	}
	m := l.Metrics(now, time.Minute)
	if m.Total != 0 || m.Excluded != 4 || m.QPS != nil || m.P95 != nil {
		t.Fatalf("non-traffic polluted empty window: %+v", m)
	}
	l.Write(Event{Time: stamp, Kind: KindRequest, Action: "pass"}) // unmeasured default zero
	l.Write(Event{Time: stamp, Kind: KindRequest, LatencyAvailable: true, Latency: 0})
	l.Write(Event{Time: stamp, Kind: KindRequest, LatencyAvailable: true, Latency: 20})
	m = l.Metrics(now, time.Minute)
	if m.Total != 3 || m.Excluded != 4 || m.LatencySamples != 2 || m.QPS == nil || *m.QPS != 3.0/60 || m.P95 == nil || *m.P95 != 20 {
		t.Fatalf("request classification/latency availability: %+v", m)
	}
}
