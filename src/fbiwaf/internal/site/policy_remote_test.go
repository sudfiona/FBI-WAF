package site

import (
	"testing"

	"fbiwaf/internal/config"
	"fbiwaf/internal/fusion"
	"fbiwaf/internal/rules"
)

func TestReloadKeepsRemotePolicyWithNonNilConfigFallback(t *testing.T) {
	p := fusion.DefaultPolicy()
	cfg := &config.Config{Mode: "block", Sites: []config.Site{{ID: "a", Name: "a", Upstream: "http://localhost", Fusion: &p}}}
	r := New(cfg, rules.New(rules.Options{}), nil)
	defer r.Close()
	if err := r.Fusion().ExpectRemotePolicy("a"); err != nil {
		t.Fatal(err)
	}
	fallback := p.Clone()
	fallback.BlockThreshold = 1.1
	next := *cfg
	next.Sites = append([]config.Site(nil), cfg.Sites...)
	next.Sites[0].Fusion = &fallback
	if err := r.ReloadChecked(&next); err != nil {
		t.Fatal(err)
	}
	if r.Fusion().Policy("a").BlockThreshold != fallback.BlockThreshold {
		t.Fatal("config did not update local fallback before remote policy arrived")
	}
	remote := p.Clone()
	remote.ObserveOnly = true
	if err := r.Fusion().SetRemotePolicy("a", 100, remote); err != nil {
		t.Fatal(err)
	}
	// An unrelated save still carries an explicit, older local Fusion policy.
	next.Sites[0].Name = "renamed"
	if err := r.ReloadChecked(&next); err != nil {
		t.Fatal(err)
	}
	if got := r.Fusion().Policy("a"); !got.ObserveOnly || got.BlockThreshold != remote.BlockThreshold || r.Fusion().PolicyRevision("a") != 100 {
		t.Fatalf("unrelated reload replaced remote policy: %+v", got)
	}
	if err := r.Fusion().SetRemotePolicy("a", 100, remote); err != nil {
		t.Fatalf("same revision refresh after config reload: %v", err)
	}
	remote.BlockThreshold = 1.15
	if err := r.Fusion().SetRemotePolicy("a", 101, remote); err != nil {
		t.Fatal(err)
	}
	if got := r.Fusion().Policy("a"); !got.ObserveOnly || got.BlockThreshold != remote.BlockThreshold || r.Fusion().PolicyRevision("a") != 101 {
		t.Fatalf("higher remote revision was not applied: %+v", got)
	}
	// Clearing the fallback cannot remove a successfully received snapshot.
	next.Sites[0].Fusion = nil
	if err := r.ReloadChecked(&next); err != nil {
		t.Fatal(err)
	}
	if err := r.Fusion().SetRemotePolicy("a", 101, remote); err != nil {
		t.Fatalf("same revision refresh after clearing config fallback: %v", err)
	}
}
