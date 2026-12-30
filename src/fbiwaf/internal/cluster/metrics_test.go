package cluster

import (
	"testing"
	"time"

	"fbiwaf/internal/audit"
)

func TestCollectUsesOnlyRequestAndAvailableLatency(t *testing.T) {
	l, err := audit.New(t.TempDir(), 1, 10, false)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	now := time.Now()
	l.Write(audit.Event{Kind: audit.KindRequest, Time: now.Add(-time.Second), LatencyAvailable: true, Latency: 25})
	l.Write(audit.Event{Kind: "management", Time: now.Add(-time.Second), LatencyAvailable: true, Latency: 999})
	l.Write(audit.Event{Kind: audit.KindRequest, Time: now.Add(-time.Second), Latency: 999})
	m, err := Collect(l, now, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if m.QPS == nil || *m.QPS != 2.0/60 || m.P95 == nil || *m.P95 != 25 || m.Samples != 1 {
		t.Fatalf("unexpected metrics: %+v", m)
	}
	l2, err := audit.New(t.TempDir(), 1, 10, false)
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()
	empty, err := Collect(l2, now, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if empty.QPS != nil || empty.P95 != nil {
		t.Fatalf("empty window must remain null: %+v", empty)
	}
}
