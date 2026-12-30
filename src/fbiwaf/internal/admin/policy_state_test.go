package admin

import (
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"fbiwaf/internal/config"
	"fbiwaf/internal/rules"
	"fbiwaf/internal/site"
)

type policyFailRuntime struct {
	*v1TestRuntime
	failure  error
	calls    int
	onReload func()
}

func (r *policyFailRuntime) ReloadChecked(c *config.Config) error {
	r.calls++
	if r.onReload != nil {
		r.onReload()
	}
	if r.failure != nil {
		return r.failure
	}
	r.Reload(c)
	return nil
}

func TestPolicyCommitConfigCompensationAndHTTPFailure(t *testing.T) {
	s, rt := newV1Test(t)
	fail := &policyFailRuntime{v1TestRuntime: rt, failure: errors.New("injected policy store failure")}
	s.rt = fail
	next := *rt.Config()
	next.Mode = config.ModeMonitor
	raw, err := json.Marshal(next)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	req := httptest.NewRequest("PUT", "/api/config", strings.NewReader(string(raw)))
	s.handleConfig(w, req)
	if w.Code != 503 {
		t.Fatalf("failure reported HTTP %d: %s", w.Code, w.Body.String())
	}
	data, err := os.ReadFile(s.path)
	if err != nil {
		t.Fatal(err)
	}
	var disk config.Config
	if err := json.Unmarshal(data, &disk); err != nil {
		t.Fatal(err)
	}
	if disk.Mode != rt.Config().Mode || rt.Config().Mode == config.ModeMonitor {
		t.Fatal("policy failure left new config committed")
	}
	if fail.calls != 1 {
		t.Fatalf("reload calls %d", fail.calls)
	}
}

func TestConfigSaveFailureDoesNotCommitPolicy(t *testing.T) {
	s, rt := newV1Test(t)
	checked := &policyFailRuntime{v1TestRuntime: rt}
	s.rt = checked
	// Config path points at an existing directory, so atomic replacement fails.
	s.path = t.TempDir()
	next := *rt.Config()
	next.Mode = config.ModeMonitor
	if err := s.saveAndReload(&next); err == nil {
		t.Fatal("config write failed but reported success")
	}
	if checked.calls != 0 || rt.Config().Mode == config.ModeMonitor {
		t.Fatal("policy/runtime published before config save")
	}
}

func TestPolicyCompensationFailureReturnsUnavailable(t *testing.T) {
	s, rt := newV1Test(t)
	checked := &policyFailRuntime{v1TestRuntime: rt, failure: errors.New("policy disk failed")}
	checked.onReload = func() {
		if err := os.Rename(s.path, s.path+".saved"); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(s.path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	s.rt = checked
	next := *rt.Config()
	next.Mode = config.ModeMonitor
	err := s.saveAndReload(&next)
	if !errors.Is(err, errPolicyCommit) || !strings.Contains(err.Error(), "config compensation failed") {
		t.Fatalf("missing dual failure diagnostic: %v", err)
	}
	w := httptest.NewRecorder()
	s.v1Mutation(w, err, nil)
	if w.Code != 503 {
		t.Fatalf("double fault reported HTTP %d", w.Code)
	}
	if rt.Config().Mode == config.ModeMonitor {
		t.Fatal("double fault published runtime config")
	}
}

func TestPolicyStoreFailureThroughRealRuntimeReturnsHTTPFailure(t *testing.T) {
	s, fixture := newV1Test(t)
	cfg := *fixture.Config()
	cfg.PolicyStateDir = t.TempDir()
	rt := site.New(&cfg, rules.New(rules.Options{}), nil)
	defer rt.Close()
	s.rt = rt
	if err := rt.Fusion().PolicyStateError(); err != nil {
		t.Fatal(err)
	}
	if err := config.Save(&cfg, s.path); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(cfg.PolicyStateDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "policy-") {
			if err := os.WriteFile(cfg.PolicyStateDir+string(os.PathSeparator)+entry.Name(), []byte("corrupt"), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	next := cfg
	next.Sites = append([]config.Site(nil), cfg.Sites...)
	p := cfg.Sites[0].Fusion.Clone()
	p.ObserveOnly = true
	next.Sites[0].Fusion = &p
	raw, err := json.Marshal(next)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.handleConfig(w, httptest.NewRequest("PUT", "/api/config", strings.NewReader(string(raw))))
	if w.Code != 503 || rt.Fusion().Policy("demo").ObserveOnly {
		t.Fatalf("policy failed publication: HTTP %d policy %+v", w.Code, rt.Fusion().Policy("demo"))
	}
}
