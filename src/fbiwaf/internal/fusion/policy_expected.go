package fusion

import "fmt"

// ExpectRemotePolicy starts the connectivity grace period before the first
// remote snapshot arrives. It preserves the local policy and never refreshes
// an existing expectation or last successful synchronization timestamp.
func (c *Center) ExpectRemotePolicy(siteID string) error {
	if siteID == "" {
		return fmt.Errorf("expected remote policy requires a site_id")
	}
	c.policyMu.Lock()
	defer c.policyMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.policyStore != nil {
		return fmt.Errorf("durable controller cannot expect remote policy")
	}
	if c.remotePolicies == nil {
		c.remotePolicies = map[string]remotePolicyState{}
	}
	if _, exists := c.remotePolicies[siteID]; !exists {
		c.remotePolicies[siteID] = remotePolicyState{LastSync: c.opts.Now()}
	}
	return nil
}
