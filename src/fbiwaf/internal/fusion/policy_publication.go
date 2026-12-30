package fusion

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// PublishPolicy binds an effective policy to a durable ordered revision without
// changing the local policy. Overlay must be pure and must not call Center methods.
// The shared policy writer lock serializes base reads, overlays and publication.
func (c *Center) PublishPolicy(siteID string, overlay func(Policy) Policy) (Policy, uint64, error) {
	c.policyMu.Lock()
	defer c.policyMu.Unlock()
	if len(siteID) > 128 || strings.ContainsAny(siteID, "\x00\r\n") {
		return Policy{}, 0, errors.New("invalid policy site identifier")
	}
	c.mu.RLock()
	p := c.policyLocked(siteID).Clone()
	if c.policyStaleLocked(siteID) {
		p.ObserveOnly = true
	}
	store, initErr := c.policyStore, c.policyStoreErr
	snapshot := policySnapshot{Format: 1, Sequence: c.policySequence, Policies: map[string]policyRecord{}, Published: clonePolicyRecords(c.policyPublished)}
	snapshot.ConfigSites = append([]string(nil), c.policyConfigSites...)
	for id, base := range c.policies {
		snapshot.Policies[id] = policyRecord{c.policyRevisions[id], base.Clone()}
	}
	c.mu.RUnlock()
	if initErr != nil {
		return Policy{}, 0, initErr
	}
	if overlay != nil {
		p = overlay(p)
	}
	if err := p.Validate(); err != nil {
		return Policy{}, 0, err
	}
	rec, exists := snapshot.Published[siteID]
	changed := !exists || !samePolicy(rec.Policy, p)
	if changed {
		if snapshot.Sequence == math.MaxUint64 {
			return Policy{}, 0, errors.New("policy revision exhausted")
		}
		snapshot.Sequence++
		p.Version = strconv.FormatUint(snapshot.Sequence, 10)
		rec = policyRecord{snapshot.Sequence, p.Clone()}
		snapshot.Published[siteID] = rec
	}
	if len(snapshot.Published) > policyStoreSites {
		return Policy{}, 0, errors.New("published policy state exceeds 4096 sites")
	}
	committed := false
	var err error
	if store != nil {
		var disk policySnapshot
		disk, err = readPolicySnapshot(store.dir)
		if err == nil && disk.Sequence != store.head {
			err = errors.New("policy state changed or regressed outside this controller")
		}
		if err == nil && changed {
			committed, err = writePolicySnapshot(store.dir, snapshot)
		}
		if err != nil && !committed {
			return Policy{}, 0, err
		}
	}
	if changed {
		c.mu.Lock()
		c.policyPublished = snapshot.Published
		c.policySequence = snapshot.Sequence
		if store != nil {
			store.head = snapshot.Sequence
		}
		c.policyStoreErr = err
		c.mu.Unlock()
	}
	if err != nil {
		return Policy{}, 0, fmt.Errorf("policy publication committed but directory durability failed: %w", err)
	}
	return rec.Policy.Clone(), rec.Revision, nil
}
