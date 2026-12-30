package fusion

import "testing"

func TestLocalPolicyWritesPreserveRemoteSnapshots(t *testing.T) {
	for _, operation := range []string{"set", "replace-stale", "replace-omitted"} {
		t.Run(operation, func(t *testing.T) {
			c := NewCenter(Options{})
			defer c.Close()
			local := DefaultPolicy()
			if err := c.SetPolicies(map[string]Policy{"a": local, "local": local}); err != nil {
				t.Fatal(err)
			}
			// Configuration compensation may capture this before a remote update.
			prior := c.LocalPolicies()
			remote := local.Clone()
			remote.ObserveOnly = true
			if err := c.SetRemotePolicy("a", 100, remote); err != nil {
				t.Fatal(err)
			}
			if err := c.SetRemotePolicy("remote-only", 200, remote); err != nil {
				t.Fatal(err)
			}
			changedLocal := local.Clone()
			changedLocal.BlockThreshold = 1.1
			prior["local"] = changedLocal
			var err error
			switch operation {
			case "set":
				err = c.SetPolicies(prior)
			case "replace-stale":
				err = c.ReplacePolicies(prior)
			case "replace-omitted":
				delete(prior, "a")
				err = c.ReplacePolicies(prior)
			}
			if err != nil {
				t.Fatal(err)
			}
			for id, revision := range map[string]uint64{"a": 100, "remote-only": 200} {
				if !samePolicy(c.Policy(id), remote) || c.PolicyRevision(id) != revision {
					t.Errorf("local %s changed remote %q snapshot: policy=%+v revision=%d", operation, id, c.Policy(id), c.PolicyRevision(id))
				}
				if err := c.SetRemotePolicy(id, revision, remote); err != nil {
					t.Errorf("same-revision remote refresh after %s: %v", operation, err)
				}
			}
			if !samePolicy(c.Policy("local"), changedLocal) {
				t.Fatal("remote protection prevented an unrelated local update")
			}
			newRemote := remote.Clone()
			newRemote.BlockThreshold = 1.15
			if err := c.SetRemotePolicy("a", 101, newRemote); err != nil {
				t.Fatal(err)
			}
			if !samePolicy(c.Policy("a"), newRemote) || c.PolicyRevision("a") != 101 {
				t.Fatal("higher remote revision was not applied")
			}
		})
	}
}

func TestConfigPolicyRemainsFallbackUntilFirstRemoteSnapshot(t *testing.T) {
	c := NewCenter(Options{})
	defer c.Close()
	p := DefaultPolicy()
	if err := c.ReplaceConfigPolicies(map[string]Policy{"a": p}, []string{"a"}); err != nil {
		t.Fatal(err)
	}
	if err := c.ExpectRemotePolicy("a"); err != nil {
		t.Fatal(err)
	}
	updated := p.Clone()
	updated.BlockThreshold = 1.1
	if err := c.ReplaceConfigPolicies(map[string]Policy{"a": updated}, []string{"a"}); err != nil {
		t.Fatal(err)
	}
	if !samePolicy(c.Policy("a"), updated) || len(c.policyConfigSites) != 1 || c.policyConfigSites[0] != "a" {
		t.Fatal("remote expectation prevented config fallback update or lost ownership")
	}
	if err := c.ReplaceConfigPolicies(nil, []string{"a"}); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.LocalPolicies()["a"]; ok {
		t.Fatal("cleared config fallback survived before first remote snapshot")
	}
	remote := p.Clone()
	remote.ObserveOnly = true
	if err := c.SetRemotePolicy("a", 100, remote); err != nil {
		t.Fatal(err)
	}
	if err := c.ReplaceConfigPolicies(map[string]Policy{"a": updated}, []string{"a"}); err != nil {
		t.Fatal(err)
	}
	if !samePolicy(c.Policy("a"), remote) || len(c.policyConfigSites) != 0 {
		t.Fatal("config took ownership of received remote snapshot")
	}
	if err := c.SetRemotePolicy("a", 100, remote); err != nil {
		t.Fatal(err)
	}
}
