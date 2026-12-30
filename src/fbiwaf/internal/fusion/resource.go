package fusion

// ShrinkEvidenceCaches halves retained evidence and replay budgets under memory
// pressure. Enforcement state (policies, bans, temporary allows) is preserved.
func (c *Center) ShrinkEvidenceCaches() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.opts.RequestCapacity = max(1, c.opts.RequestCapacity/2)
	c.opts.AlertCapacity = max(1, c.opts.AlertCapacity/2)
	// Persistent labels also enforce train/regression separation. Evicting
	// their index would allow a later label to cross partitions or overfill disk.
	if c.opts.FeedbackDir == "" {
		c.opts.SampleCapacity = max(1, c.opts.SampleCapacity/2)
	}
	removed := 0
	for len(c.requestOrder) > c.opts.RequestCapacity {
		k := c.requestOrder[0]
		c.requestOrder = c.requestOrder[1:]
		delete(c.requests, k)
		delete(c.requestFingerprints, k)
		removed++
	}
	// Copy slices to release references to the old backing arrays.
	c.requestOrder = append([]string(nil), c.requestOrder...)
	for len(c.alerts) > c.opts.AlertCapacity {
		oldest := ""
		for k, a := range c.alerts {
			if oldest == "" || a.UpdatedAt.Before(c.alerts[oldest].UpdatedAt) || (a.UpdatedAt.Equal(c.alerts[oldest].UpdatedAt) && k < oldest) {
				oldest = k
			}
		}
		delete(c.alerts, oldest)
		removed++
	}
	if len(c.samples) > c.opts.SampleCapacity {
		removed += len(c.samples) - c.opts.SampleCapacity
		c.samples = c.samples[len(c.samples)-c.opts.SampleCapacity:]
	}
	c.samples = append([]Sample(nil), c.samples...)
	return removed
}
