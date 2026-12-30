package fusion

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func durableCenter(t *testing.T, dir string) *Center {
	t.Helper()
	c := NewCenter(Options{})
	t.Cleanup(c.Close)
	if err := c.EnablePolicyStore(dir); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestPolicyStoreRestartMonotonicRemoteCompatible(t *testing.T) {
	dir := t.TempDir()
	controller := durableCenter(t, dir)
	p := DefaultPolicy()
	if err := controller.SetPolicy("site-a", p); err != nil {
		t.Fatal(err)
	}
	consumer := NewCenter(Options{})
	defer consumer.Close()
	for i := 0; i < 4; i++ {
		p.ObserveOnly = i%2 == 0
		if err := controller.SetPolicy("site-a", p); err != nil {
			t.Fatal(err)
		}
	}
	before := controller.PolicyRevision("site-a")
	if err := consumer.SetRemotePolicy("site-a", before, controller.Policy("site-a")); err != nil {
		t.Fatal(err)
	}
	controller.Close()
	controller = durableCenter(t, dir)
	if got := controller.PolicyRevision("site-a"); got != before {
		t.Fatalf("restart %d != %d", got, before)
	}
	if err := controller.SetPolicy("site-a", p); err != nil {
		t.Fatal(err)
	}
	if controller.PolicyRevision("site-a") != before {
		t.Fatal("unchanged startup config advanced revision")
	}
	p.ObserveOnly = !p.ObserveOnly
	if err := controller.SetPolicy("site-a", p); err != nil {
		t.Fatal(err)
	}
	if controller.PolicyRevision("site-a") <= before {
		t.Fatal("revision regressed")
	}
	if err := consumer.SetRemotePolicy("site-a", controller.PolicyRevision("site-a"), controller.Policy("site-a")); err != nil {
		t.Fatal(err)
	}
	if err := consumer.SetRemotePolicy("site-a", before, p); err == nil {
		t.Fatal("remote accepted rollback")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) > 2 {
		t.Fatalf("unbounded snapshots: %d", len(entries))
	}
}

func TestPolicyStoreRejectsCorruptHighestWithoutFallback(t *testing.T) {
	dir := t.TempDir()
	c := durableCenter(t, dir)
	p := DefaultPolicy()
	_ = c.SetPolicy("a", p)
	p.ObserveOnly = true
	_ = c.SetPolicy("a", p)
	path := filepath.Join(dir, policyFilename(c.PolicyRevision("a")))
	if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	next := NewCenter(Options{})
	defer next.Close()
	if err := next.EnablePolicyStore(dir); err == nil {
		t.Fatal("accepted corrupt latest snapshot")
	}
	if err := next.SetPolicy("a", p); err == nil {
		t.Fatal("silently reset after corruption")
	}
	if err := c.SetPolicy("b", p); err == nil {
		t.Fatal("running controller ignored disk corruption")
	}
	if c.PolicyRevision("b") != 0 {
		t.Fatal("failed write partially published")
	}
}

func TestPolicyStoreBatchFailureNoPublicationAndNoDetectionLock(t *testing.T) {
	c := durableCenter(t, t.TempDir())
	p := DefaultPolicy()
	if err := c.SetPolicies(map[string]Policy{"a": p, "b": p}); err != nil {
		t.Fatal(err)
	}
	revA, revB := c.PolicyRevision("a"), c.PolicyRevision("b")
	old := writePolicyState
	defer func() { writePolicyState = old }()
	entered, release := make(chan struct{}), make(chan struct{})
	writePolicyState = func(string, policySnapshot) (bool, error) {
		close(entered)
		<-release
		return false, errors.New("injected disk failure")
	}
	p.ObserveOnly = true
	done := make(chan error, 1)
	go func() { done <- c.SetPolicies(map[string]Policy{"a": p, "b": p}) }()
	<-entered
	read := make(chan bool, 1)
	go func() { read <- c.Policy("a").ObserveOnly }()
	select {
	case changed := <-read:
		if changed {
			t.Fatal("candidate visible before disk commit")
		}
	case <-time.After(time.Second):
		close(release)
		t.Fatal("disk IO blocked policy readers")
	}
	close(release)
	if err := <-done; err == nil {
		t.Fatal("disk failure returned success")
	}
	if c.PolicyRevision("a") != revA || c.PolicyRevision("b") != revB {
		t.Fatal("partial batch revision")
	}
}

func TestPolicyStoreBoundsAndRejectsExternalRegression(t *testing.T) {
	t.Run("oversize", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, policyFilename(1)), []byte(strings.Repeat("x", policyStoreLimit+1)), 0600); err != nil {
			t.Fatal(err)
		}
		c := NewCenter(Options{})
		defer c.Close()
		if c.EnablePolicyStore(dir) == nil {
			t.Fatal("accepted oversized snapshot")
		}
	})
	t.Run("deleted state", func(t *testing.T) {
		dir := t.TempDir()
		c := durableCenter(t, dir)
		p := DefaultPolicy()
		_ = c.SetPolicy("a", p)
		if err := os.Remove(filepath.Join(dir, policyFilename(c.PolicyRevision("a")))); err != nil {
			t.Fatal(err)
		}
		p.ObserveOnly = true
		if c.SetPolicy("a", p) == nil {
			t.Fatal("accepted external state regression")
		}
	})
}

func TestPolicyStoreDirectorySyncFailureReportsCommittedRevision(t *testing.T) {
	dir := t.TempDir()
	c := durableCenter(t, dir)
	p := DefaultPolicy()
	if err := c.SetPolicy("a", p); err != nil {
		t.Fatal(err)
	}
	before := c.PolicyRevision("a")
	old := syncPolicyDirectory
	defer func() { syncPolicyDirectory = old }()
	syncPolicyDirectory = func(string) error { return errors.New("injected directory sync failure") }
	p.ObserveOnly = true
	err := c.SetPolicy("a", p)
	if err == nil || !strings.Contains(err.Error(), "committed but directory durability failed") {
		t.Fatalf("error did not identify commit point: %v", err)
	}
	if c.PolicyRevision("a") <= before || !c.Policy("a").ObserveOnly {
		t.Fatal("renamed snapshot not reflected in memory")
	}
	syncPolicyDirectory = old
	recovered := durableCenter(t, dir)
	if recovered.PolicyRevision("a") != c.PolicyRevision("a") || !recovered.Policy("a").ObserveOnly {
		t.Fatal("recovery disagreed with committed state")
	}
}

func TestPolicyStoreExactCompensationRemovesNewSites(t *testing.T) {
	dir := t.TempDir()
	c := durableCenter(t, dir)
	p := DefaultPolicy()
	if err := c.SetPolicy("old", p); err != nil {
		t.Fatal(err)
	}
	prior := c.LocalPolicies()
	priorRev := c.PolicyRevision("old")
	q := p.Clone()
	q.ObserveOnly = true
	if err := c.SetPolicies(map[string]Policy{"old": q, "new": q}); err != nil {
		t.Fatal(err)
	}
	if err := c.ReplacePolicies(prior); err != nil {
		t.Fatal(err)
	}
	if len(c.LocalPolicies()) != 1 || c.PolicyRevision("new") != 0 || c.Policy("old").ObserveOnly || c.PolicyRevision("old") <= priorRev {
		t.Fatal("exact compensation failed")
	}
	recovered := durableCenter(t, dir)
	if len(recovered.LocalPolicies()) != 1 || recovered.Policy("old").ObserveOnly {
		t.Fatal("compensation did not survive restart")
	}
	if err := c.ReplacePolicies(map[string]Policy{}); err != nil {
		t.Fatal(err)
	}
	empty := durableCenter(t, dir)
	if len(empty.LocalPolicies()) != 0 {
		t.Fatal("empty compensated policy set did not recover")
	}
}

func TestConfigPolicyReconciliationRetiresPublicationDurably(t *testing.T) {
	dir := t.TempDir()
	c := durableCenter(t, dir)
	p := DefaultPolicy()
	if err := c.ReplaceConfigPolicies(map[string]Policy{"a": p}, []string{"a"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.PublishPolicy("a", nil); err != nil {
		t.Fatal(err)
	}
	// An unrelated explicit policy and global fallback survive reconciliation.
	if err := c.SetPolicies(map[string]Policy{"explicit": p, "": p}); err != nil {
		t.Fatal(err)
	}
	if err := c.ReplaceConfigPolicies(nil, nil); err != nil {
		t.Fatal(err)
	}
	restarted := durableCenter(t, dir)
	if _, ok := restarted.policyPublished["a"]; ok {
		t.Fatal("deleted site publication survived restart")
	}
	if _, ok := restarted.LocalPolicies()["a"]; ok {
		t.Fatal("deleted config policy survived restart")
	}
	if len(restarted.LocalPolicies()) != 2 {
		t.Fatal("explicit policy removed")
	}
}

func TestConfigPolicyReconciliationPreservesRemoteConsumer(t *testing.T) {
	c := NewCenter(Options{})
	defer c.Close()
	p := DefaultPolicy()
	if err := c.ReplaceConfigPolicies(map[string]Policy{"a": p}, []string{"a"}); err != nil {
		t.Fatal(err)
	}
	remote := p.Clone()
	remote.ObserveOnly = true
	if err := c.SetRemotePolicy("a", 100, remote); err != nil {
		t.Fatal(err)
	}
	if err := c.SetRemotePolicy("remote", 101, remote); err != nil {
		t.Fatal(err)
	}
	if err := c.ReplaceConfigPolicies(map[string]Policy{"a": p}, []string{"a"}); err != nil {
		t.Fatal(err)
	}
	if err := c.SetRemotePolicy("a", 100, remote); err != nil {
		t.Fatalf("unchanged remote refresh after config reload: %v", err)
	}
	if err := c.ReplaceConfigPolicies(nil, []string{"a"}); err != nil {
		t.Fatal(err)
	}
	if !c.Policy("a").ObserveOnly || c.PolicyRevision("a") != 100 || !c.Policy("remote").ObserveOnly || c.PolicyRevision("remote") != 101 {
		t.Fatal("config reload removed remote policies")
	}
}

func TestConfigPolicyOwnershipSurvivesPublicationAndRestart(t *testing.T) {
	dir := t.TempDir()
	c := durableCenter(t, dir)
	p := DefaultPolicy()
	if err := c.ReplaceConfigPolicies(map[string]Policy{"a": p}, []string{"a"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.PublishPolicy("a", nil); err != nil {
		t.Fatal(err)
	}
	restarted := durableCenter(t, dir)
	if err := restarted.ReplaceConfigPolicies(nil, nil); err != nil {
		t.Fatal(err)
	}
	if len(restarted.LocalPolicies()) != 0 || len(restarted.policyPublished) != 0 {
		t.Fatal("restart lost configuration ownership")
	}
}
