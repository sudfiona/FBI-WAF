package fusion

import (
	"fmt"
	"sort"
	"time"
)

type Probe struct {
	ID           string    `json:"id"`
	SiteID       string    `json:"site_id"`
	Runtime      string    `json:"runtime"`
	Version      string    `json:"version,omitempty"`
	Hostname     string    `json:"hostname,omitempty"`
	Mode         string    `json:"mode"`
	LastSeen     time.Time `json:"last_seen"`
	Online       bool      `json:"online"`
	BlockEnabled bool      `json:"block_enabled"`
}

const ProbeHeartbeatTTL = 90 * time.Second

// Heartbeat must only be called after transport authentication. LastSeen and
// policy eligibility are server-owned, never accepted from the probe payload.
func (c *Center) Heartbeat(p Probe) error {
	if p.ID == "" || p.SiteID == "" {
		return fmt.Errorf("probe id and site_id required")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	old, exists := c.probes[p.ID]
	if exists && old.SiteID != p.SiteID {
		return fmt.Errorf("probe site identity cannot change")
	}
	if !exists && len(c.probes) >= c.opts.RequestCapacity {
		now := c.opts.Now()
		for id, old := range c.probes {
			if now.Sub(old.LastSeen) >= ProbeHeartbeatTTL {
				delete(c.probes, id)
			}
		}
		if len(c.probes) >= c.opts.RequestCapacity {
			return fmt.Errorf("probe capacity reached")
		}
	}
	policy := c.policyLocked(p.SiteID)
	if exists {
		p.Mode = old.Mode
	} else {
		p.Mode = "alert"
	}
	p.LastSeen = c.opts.Now()
	p.Online = true
	p.BlockEnabled = p.Mode == "block" && policy.EnableRASP && !policy.ObserveOnly && !c.policyStaleLocked(p.SiteID)
	if p.Mode == "off" {
		p.BlockEnabled = false
	}
	c.probes[p.ID] = p
	return nil
}

// SetProbeMode records an authenticated operator policy change. Offline probes
// may retain configuration but are never reported as eligible to block.
func (c *Center) SetProbeMode(id, mode string) error {
	if mode != "alert" && mode != "block" && mode != "off" {
		return fmt.Errorf("invalid probe mode")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	p, ok := c.probes[id]
	if !ok {
		return fmt.Errorf("probe not found")
	}
	p.Mode = mode
	policy := c.policyLocked(p.SiteID)
	p.BlockEnabled = mode == "block" && policy.EnableRASP && c.opts.Now().Sub(p.LastSeen) < ProbeHeartbeatTTL && !policy.ObserveOnly && !c.policyStaleLocked(p.SiteID)
	if mode == "off" {
		p.BlockEnabled = false
	}
	c.probes[id] = p
	return nil
}

func (c *Center) Probes() []Probe {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]Probe, 0, len(c.probes))
	now := c.opts.Now()
	for _, p := range c.probes {
		p.Online = now.Sub(p.LastSeen) < ProbeHeartbeatTTL
		policy := c.policyLocked(p.SiteID)
		p.BlockEnabled = p.Online && p.Mode == "block" && policy.EnableRASP && !policy.ObserveOnly && !c.policyStaleLocked(p.SiteID)
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (c *Center) ProbeCanBlock(id string) bool {
	for _, p := range c.Probes() {
		if p.ID == id {
			return p.BlockEnabled
		}
	}
	return false
}

// ProbeMode returns the current server-owned setting for heartbeat polling.
func (c *Center) ProbeMode(id string) (string, bool) {
	for _, p := range c.Probes() {
		if p.ID == id {
			return p.Mode, p.Online
		}
	}
	return "", false
}
func (c *Center) ReportRASP(e Event) EventOutcome { e.Source = ModuleRASP; return c.ReportEvent(e) }
func (c *Center) ReportHIPS(e Event) EventOutcome { e.Source = ModuleHIPS; return c.ReportEvent(e) }
