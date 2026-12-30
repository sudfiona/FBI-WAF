package main

import (
	"context"
	"log"
	"os"
	"sync"
	"time"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/resource"
	"fbiwaf/internal/site"
)

// FBIWAF_RESOURCE_MONITOR=0 opts out of host pressure management.
func startResourceManager(runtime *site.Runtime, alog *audit.Logger) func() {
	if os.Getenv("FBIWAF_RESOURCE_MONITOR") == "0" {
		return func() {}
	}
	hooks := resource.Hooks{SetCPUDegraded: runtime.Fusion().SetOverloaded, ShrinkEvidence: runtime.Fusion().ShrinkEvidenceCaches}
	if alog != nil {
		hooks.ShrinkLogs = alog.ShrinkBuffers
	}
	m := resource.New(resource.NewHostSampler(), hooks, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		var previous resource.Stats
		for {
			m.Step(ctx)
			current := m.Stats()
			if current.ResourceDegrade != previous.ResourceDegrade || current.MemoryPressure != previous.MemoryPressure || current.SampleErrors == 1 && previous.SampleErrors == 0 {
				log.Printf("[resource] source=%s cpu_valid=%v cpu=%.1f%% memory=%.1f%% resource_degrade=%d memory_pressure=%d evidence_evicted=%d logs_evicted=%d sample_errors=%d", current.Last.Source, current.Last.CPUValid, current.Last.CPUPercent, current.Last.MemoryPercent, current.ResourceDegrade, current.MemoryPressure, current.EvidenceEvicted, current.LogsEvicted, current.SampleErrors)
			}
			previous = current
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
	log.Printf("[resource] host CPU >85%% for 30s degrades high semantic mode; growing memory >80%% shrinks caches")
	var once sync.Once
	return func() { once.Do(func() { cancel(); <-done }) }
}
