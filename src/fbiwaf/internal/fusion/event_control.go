package fusion

import "time"

type eventRate struct {
	Second int64
	Seen   uint64
}

// EventIngressStats distinguishes deliberate flood sampling from queue pressure.
func (c *Center) EventIngressStats() map[string]uint64 {
	return map[string]uint64{"probe_flood_sampled": c.eventSampled.Load(), "queue_rejected": c.eventRejected.Load()}
}

// Event IDs are scoped to authenticated site and probe identity. The cache is
// bounded and retained longer than the client retry horizon (60 minutes).
func (c *Center) duplicateEventLocked(e Event, now time.Time) bool {
	if e.EventID == "" {
		return false // legacy clients do not have an idempotency key
	}
	if c.eventIDs == nil {
		c.eventIDs = make(map[string]time.Time)
	}
	k := e.SiteID + "\x00" + e.ProbeID + "\x00" + e.EventID
	if until, ok := c.eventIDs[k]; ok && now.Before(until) {
		return true
	}
	for key, until := range c.eventIDs {
		if !now.Before(until) {
			delete(c.eventIDs, key)
		}
	}
	if len(c.eventIDs) >= c.opts.AlertCapacity*10 {
		var oldest string
		var stamp time.Time
		for key, until := range c.eventIDs {
			if oldest == "" || until.Before(stamp) {
				oldest, stamp = key, until
			}
		}
		delete(c.eventIDs, oldest)
	}
	c.eventIDs[k] = now.Add(61 * time.Minute)
	return false
}

// Validate before consuming a flood quota or acknowledging deliberate sampling.
// Transport adapters must bind ProbeID to the authenticated certificate; empty
// ProbeID is retained solely for trusted in-process legacy producers.
func (c *Center) eventRejectionLocked(e Event, now time.Time) string {
	if e.Source != ModuleRASP && e.Source != ModuleHIPS {
		return "invalid event source"
	}
	if e.TraceID == "" || e.SiteID == "" || e.RiskLevel < RiskInfo || e.RiskLevel > RiskCritical {
		return "invalid event identity or risk"
	}
	if e.ProbeID != "" {
		probe, registered := c.probes[e.ProbeID]
		if !registered || probe.SiteID != e.SiteID {
			return "probe not registered for site"
		}
	}
	if !e.OccurredAt.IsZero() && (now.Sub(e.OccurredAt) > time.Hour || e.OccurredAt.Sub(now) > 5*time.Minute) {
		return "event outside retry horizon"
	}
	return ""
}

// ReportIngressEvent applies the same per-site flood sampling and idempotent
// processing to synchronous authenticated HTTP/gRPC ingress adapters.
func (c *Center) ReportIngressEvent(e Event) EventOutcome {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return EventOutcome{Reason: "event processor closed"}
	}
	if reason := c.eventRejectionLocked(e, c.opts.Now()); reason != "" {
		c.mu.Unlock()
		return EventOutcome{Reason: reason}
	}
	if c.eventRates == nil {
		c.eventRates = make(map[string]eventRate)
	}
	second := c.opts.Now().Unix()
	rate := c.eventRates[e.SiteID]
	if rate.Second != second {
		rate = eventRate{Second: second}
	}
	rate.Seen++
	if len(c.eventRates) >= c.opts.BanCapacity {
		for site, bucket := range c.eventRates {
			if bucket.Second != second {
				delete(c.eventRates, site)
			}
		}
		if _, ok := c.eventRates[e.SiteID]; !ok && len(c.eventRates) >= c.opts.BanCapacity {
			c.mu.Unlock()
			c.eventRejected.Add(1)
			return EventOutcome{Reason: "probe_flood site capacity exceeded"}
		}
	}
	c.eventRates[e.SiteID] = eventRate{Second: second, Seen: rate.Seen}
	if rate.Seen > 200 && ((rate.Seen-200)%10 != 0 || rate.Seen > 400) {
		c.mu.Unlock()
		c.eventSampled.Add(1)
		return EventOutcome{Accepted: true, Reason: "probe_flood sampled"}
	}
	c.mu.Unlock()
	return c.ReportEvent(e)
}
