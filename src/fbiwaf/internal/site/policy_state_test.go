package site

import (
	"os"
	"path/filepath"
	"testing"

	"fbiwaf/internal/config"
	"fbiwaf/internal/fusion"
	"fbiwaf/internal/rules"
)

func TestDurablePolicyRuntimeReloadFailureKeepsAllSites(t *testing.T) {
	dir := t.TempDir()
	p := fusion.DefaultPolicy()
	cfg := &config.Config{PolicyStateDir: dir, Sites: []config.Site{{ID: "a", Name: "a", Upstream: "http://localhost", Fusion: &p}, {ID: "b", Name: "b", Upstream: "http://localhost", Fusion: &p}}}
	r := New(cfg, rules.New(rules.Options{}), nil)
	defer r.Close()
	if err := r.Fusion().PolicyStateError(); err != nil {
		t.Fatal(err)
	}
	before := r.Fusion().PolicyRevision("a")
	if err := r.ReloadChecked(cfg); err != nil {
		t.Fatal(err)
	}
	if r.Fusion().PolicyRevision("a") != before {
		t.Fatal("unchanged reload advanced revision")
	}
	// Replace the directory with a file to fail all state IO deterministically.
	if err := os.Rename(dir, dir+"-saved"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(dir); _ = os.Rename(dir+"-saved", dir) })
	if err := os.WriteFile(dir, []byte("blocked"), 0600); err != nil {
		t.Fatal(err)
	}
	next := *cfg
	next.Sites = append([]config.Site(nil), cfg.Sites...)
	q := p.Clone()
	q.ObserveOnly = true
	next.Sites[0].Fusion = &q
	next.Sites[1].Fusion = &q
	if err := r.ReloadChecked(&next); err == nil {
		t.Fatal("failed persistence returned success")
	}
	if r.Config() != cfg || r.Fusion().Policy("a").ObserveOnly || r.Fusion().Policy("b").ObserveOnly || r.Fusion().PolicyRevision("a") != before {
		t.Fatal("failed reload published partial state")
	}
	_ = os.Remove(dir)
	if err := os.Rename(dir+"-saved", dir); err != nil {
		t.Fatal(err)
	}
	if err := r.ReloadChecked(&next); err != nil {
		t.Fatal(err)
	}
	if r.Fusion().PolicyRevision("a") <= before {
		t.Fatal("retry did not advance revision")
	}
	r.Close()
	restarted := New(&next, rules.New(rules.Options{}), nil)
	defer restarted.Close()
	if err := restarted.Fusion().PolicyStateError(); err != nil {
		t.Fatal(err)
	}
	if restarted.Fusion().PolicyRevision("a") != r.Fusion().PolicyRevision("a") {
		t.Fatal("runtime restart changed stable snapshot")
	}
	if err := os.WriteFile(filepath.Join(dir, "policy-99999999999999999999.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	broken := New(&next, rules.New(rules.Options{}), nil)
	defer broken.Close()
	if broken.Fusion().PolicyStateError() == nil {
		t.Fatal("corrupt controller startup accepted")
	}
}

func TestDurablePolicyRemovalClearReuseAndRestart(t *testing.T) {
	for _, removeSite := range []bool{false, true} {
		t.Run(map[bool]string{false: "clear-fusion", true: "delete-site"}[removeSite], func(t *testing.T) {
			dir := t.TempDir()
			p := fusion.DefaultPolicy()
			p.ObserveOnly = true
			cfg := &config.Config{PolicyStateDir: dir, Mode: "block", Sites: []config.Site{{ID: "a", Name: "a", Upstream: "http://localhost", Fusion: &p}}}
			r := New(cfg, rules.New(rules.Options{}), nil)
			defer r.Close()
			global := fusion.DefaultPolicy()
			global.GlobalWhitelistIP = []string{"192.0.2.1"}
			if err := r.Fusion().SetPolicies(map[string]fusion.Policy{"": global, "explicit": global}); err != nil {
				t.Fatal(err)
			}
			_, before, err := r.FusionPolicySnapshot("a")
			if err != nil {
				t.Fatal(err)
			}
			next := *cfg
			next.Sites = append([]config.Site(nil), cfg.Sites...)
			next.Sites[0].Fusion = nil
			if removeSite {
				next.Sites = nil
			}
			if err := r.ReloadChecked(&next); err != nil {
				t.Fatal(err)
			}
			check := func(rt *Runtime) {
				t.Helper()
				local := rt.Fusion().LocalPolicies()
				if _, ok := local["a"]; ok {
					t.Fatal("retired config policy survived")
				}
				if len(local[""].GlobalWhitelistIP) != 1 || len(local["explicit"].GlobalWhitelistIP) != 1 {
					t.Fatal("explicit policies were removed")
				}
				if rt.Fusion().RollbackPolicy("a") {
					t.Fatal("rollback resurrected retired policy")
				}
				if removeSite {
					if _, _, err := rt.FusionPolicySnapshot("a"); err == nil {
						t.Fatal("deleted site publication accepted")
					}
				} else if got, _, err := rt.FusionPolicySnapshot("a"); err != nil || got.ObserveOnly {
					t.Fatalf("cleared policy did not use global fallback: %+v %v", got, err)
				}
			}
			check(r)
			r.Close()
			restarted := New(&next, rules.New(rules.Options{}), nil)
			defer restarted.Close()
			check(restarted)
			if removeSite {
				reused := next
				reused.Sites = []config.Site{{ID: "a", Name: "new", Upstream: "http://localhost"}}
				if err := restarted.ReloadChecked(&reused); err != nil {
					t.Fatal(err)
				}
				got, revision, err := restarted.FusionPolicySnapshot("a")
				if err != nil || got.ObserveOnly || revision <= before {
					t.Fatalf("ID reuse retained old policy/revision: %+v %d %v", got, revision, err)
				}
			}
		})
	}
}
