package resource

import (
	"context"
	"errors"
	"testing"
	"time"
)

type fakeSampler struct {
	value Sample
	err   error
}

func (s *fakeSampler) Sample(context.Context) (Sample, error) { return s.value, s.err }
func TestSustainedCPUAndMemoryPressure(t *testing.T) {
	now := time.Unix(100, 0)
	s := &fakeSampler{value: Sample{CPUPercent: 86, CPUValid: true, MemoryPercent: 81, MemoryValid: true, Source: "test"}}
	var transitions []bool
	m := New(s, Hooks{SetCPUDegraded: func(v bool) { transitions = append(transitions, v) }, ShrinkEvidence: func() int { return 4 }, ShrinkLogs: func() int { return 3 }}, func() time.Time { return now })
	m.Step(context.Background())
	now = now.Add(29 * time.Second)
	m.Step(context.Background())
	if m.Stats().CPUDegraded {
		t.Fatal("degraded before 30 seconds")
	}
	now = now.Add(time.Second)
	s.value.MemoryPercent = 82
	m.Step(context.Background())
	st := m.Stats()
	if !st.CPUDegraded || st.ResourceDegrade != 1 || st.MemoryPressure != 1 || st.EvidenceEvicted != 4 || st.LogsEvicted != 3 {
		t.Fatalf("stats=%+v", st)
	}
	m.Step(context.Background())
	if m.Stats().MemoryPressure != 1 {
		t.Fatal("stable memory triggered shrink")
	}
	s.value.CPUPercent = 85
	m.Step(context.Background())
	if m.Stats().CPUDegraded || len(transitions) != 2 || transitions[1] {
		t.Fatalf("transitions=%v", transitions)
	}
}
func TestUnknownOrFailedSamplesBreakSustainedWindow(t *testing.T) {
	now := time.Unix(100, 0)
	s := &fakeSampler{value: Sample{CPUPercent: 99, CPUValid: true}}
	m := New(s, Hooks{}, func() time.Time { return now })
	m.Step(context.Background())
	now = now.Add(29 * time.Second)
	s.value.CPUValid = false
	m.Step(context.Background())
	now = now.Add(time.Second)
	s.value.CPUValid = true
	m.Step(context.Background())
	if m.Stats().CPUDegraded {
		t.Fatal("unknown sample counted toward continuous CPU pressure")
	}
	s.err = errors.New("unavailable")
	m.Step(context.Background())
	if m.Stats().SampleErrors != 1 {
		t.Fatal("error not counted")
	}
}
func TestNativeSamplerReportsHonestSource(t *testing.T) {
	s := NewHostSampler()
	first, err := s.Sample(context.Background())
	if err != nil {
		t.Skip(err)
	}
	if first.Source == "" || first.CPUValid || !first.MemoryValid {
		t.Fatalf("first=%+v", first)
	}
	if first.MemoryPercent < 0 || first.MemoryPercent > 100 {
		t.Fatalf("memory=%v", first.MemoryPercent)
	}
}
