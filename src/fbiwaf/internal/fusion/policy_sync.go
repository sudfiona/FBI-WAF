package fusion

import (
	"fmt"
	"reflect"
	"strconv"
	"time"
)

type remotePolicyState struct {
	Revision uint64
	LastSync time.Time
}

func (c *Center) setPolicyLocked(siteID string, p Policy) {
	if c.policyRevisions == nil {
		c.policyRevisions = map[string]uint64{}
	}
	old, exists := c.policies[siteID]
	a, b := old.Clone(), p.Clone()
	a.Version, b.Version = "", ""
	if exists && reflect.DeepEqual(a, b) {
		return
	}
	if exists {
		c.previous[siteID] = old
	}
	c.policySequence++
	c.policyRevisions[siteID] = c.policySequence
	p.Version = strconv.FormatUint(c.policySequence, 10)
	c.policies[siteID] = p.Clone()
}

// PolicyRevision is monotonic across controller restarts when EnablePolicyStore
// uses the same state directory. Remote snapshots retain the controller revision.
func (c *Center) PolicyRevision(siteID string) uint64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if state, ok := c.remotePolicies[siteID]; ok {
		return state.Revision
	}
	if revision, ok := c.policyRevisions[siteID]; ok {
		return revision
	}
	return c.policyRevisions[""]
}

// SetRemotePolicy applies a validated watch snapshot and refreshes connectivity
// even if its revision is unchanged. Stale/out-of-order payloads are rejected.
func (c *Center) SetRemotePolicy(siteID string, revision uint64, p Policy) error {
	if err := p.Validate(); err != nil {
		return err
	}
	if revision == 0 {
		return fmt.Errorf("remote policy revision must be positive")
	}
	c.policyMu.Lock()
	defer c.policyMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.policyStore != nil {
		return fmt.Errorf("remote policy cannot replace durable controller state")
	}
	if c.remotePolicies == nil {
		c.remotePolicies = map[string]remotePolicyState{}
	}
	state, exists := c.remotePolicies[siteID]
	if exists && revision < state.Revision {
		return fmt.Errorf("remote policy revision regressed")
	}
	if exists && revision == state.Revision {
		a, b := c.policies[siteID].Clone(), p.Clone()
		a.Version, b.Version = "", ""
		if !reflect.DeepEqual(a, b) {
			return fmt.Errorf("remote policy changed without revision")
		}
	} else {
		c.setPolicyLocked(siteID, p)
		applied := c.policies[siteID]
		applied.Version = strconv.FormatUint(revision, 10)
		c.policies[siteID] = applied
	}
	c.remotePolicies[siteID] = remotePolicyState{revision, c.opts.Now()}
	return nil
}

func (c *Center) policyStaleLocked(siteID string) bool {
	state, ok := c.remotePolicies[siteID]
	if !ok {
		state, ok = c.remotePolicies[""]
	}
	return ok && c.opts.Now().Sub(state.LastSync) > 10*time.Minute
}

func (c *Center) PolicyStale(siteID string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.policyStaleLocked(siteID)
}
