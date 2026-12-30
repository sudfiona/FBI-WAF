package admin

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"fbiwaf/internal/rules"
	"fbiwaf/internal/ruleset"
	"fbiwaf/internal/tx"
)

// These tests intentionally remain sequential: the shared v1 runtime fixture
// does not promise concurrent writes to its configuration fields.
type reloadAtomicFixture struct {
	rt              *v1TestRuntime
	server          *httptest.Server
	target, sibling string
	oldTarget       string
	oldSibling      string
	stats           rules.Stats
	items           []rules.RuleInfo
	disabled        []string
}

func reloadAtomicRule(id, uri string) string {
	return fmt.Sprintf(`SecRule REQUEST_URI "@streq %s" "id:%s,phase:1,deny,status:403,t:none"`, uri, id)
}

func newReloadAtomicFixture(t *testing.T) *reloadAtomicFixture {
	t.Helper()
	s, rt := newV1Test(t)
	dir := t.TempDir()
	f := &reloadAtomicFixture{
		rt: rt, target: filepath.Join(dir, "target.conf"), sibling: filepath.Join(dir, "sibling.conf"),
		oldTarget:  reloadAtomicRule("9900060", "/round60/old-target") + "\n" + reloadAtomicRule("9900061", "/round60/disabled") + "\n",
		oldSibling: reloadAtomicRule("9900062", "/round60/old-sibling") + "\n",
	}
	f.write(t, f.target, f.oldTarget)
	f.write(t, f.sibling, f.oldSibling)
	rt.cfg.Rules.Files = []string{f.target, f.sibling}
	rt.cfg.Rules.Disabled = []string{"9900061", "9900099"}
	files := ruleset.Load()
	files[f.target], files[f.sibling] = f.oldTarget, f.oldSibling
	rt.Engine().Load(files)
	rt.Engine().SetDisabled(rt.cfg.Rules.Disabled)
	if got := rt.Engine().Stats(); len(got.Errors) != 0 {
		t.Fatalf("invalid baseline fixture: %+v", got)
	}
	f.stats, f.items, f.disabled = rt.Engine().Stats(), rt.Engine().Items("", "", 0), rt.Engine().DisabledIDs()
	f.server = httptest.NewServer(s.Handler())
	t.Cleanup(s.Close)
	t.Cleanup(f.server.Close)
	f.assertOldBehavior(t)
	return f
}

func (f *reloadAtomicFixture) write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func (f *reloadAtomicFixture) request(t *testing.T, method, endpoint, path, content, token string, want int) string {
	t.Helper()
	payload := map[string]string{}
	if method == http.MethodPut {
		payload["path"], payload["content"] = path, content
	}
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(method, f.server.URL+endpoint, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.SetBasicAuth(f.rt.cfg.Admin.User, f.rt.cfg.Admin.Password)
	}
	res, err := f.server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != want {
		t.Errorf("%s %s: status=%d want=%d body=%s", method, endpoint, res.StatusCode, want, data)
	}
	return string(data)
}

func (f *reloadAtomicFixture) match(t *testing.T, method, uri, id string, want bool) {
	t.Helper()
	transaction := tx.New()
	if err := transaction.Populate(httptest.NewRequest(method, "http://example.test"+uri, nil), "demo", "", nil, 1024); err != nil {
		t.Fatal(err)
	}
	f.rt.Engine().Detect(transaction, 1, nil)
	found := false
	for _, finding := range transaction.Findings() {
		found = found || finding.RuleID == id
	}
	if found != want {
		t.Errorf("%s %s rule=%s matched=%v want=%v findings=%+v", method, uri, id, found, want, transaction.Findings())
	}
}

func (f *reloadAtomicFixture) assertOldBehavior(t *testing.T) {
	t.Helper()
	f.match(t, http.MethodGet, "/round60/old-target", "9900060", true)
	f.match(t, http.MethodGet, "/round60/old-sibling", "9900062", true)
	f.match(t, http.MethodGet, "/round60/disabled", "9900061", false)
	f.match(t, http.MethodGet, "/round60/new-target", "9900063", false)
	f.match(t, http.MethodGet, "/round60/new-sibling", "9900064", false)
	f.match(t, http.MethodGet, "/round60/partial", "9900065", false)
	f.match(t, http.MethodTrace, "/round60/builtin", "100001", true)
}

func (f *reloadAtomicFixture) assertUnchanged(t *testing.T) {
	t.Helper()
	if got := f.rt.Engine().Stats(); !reflect.DeepEqual(got, f.stats) {
		t.Errorf("rejected reload changed Stats: got=%+v want=%+v", got, f.stats)
	}
	if got := f.rt.Engine().Items("", "", 0); !reflect.DeepEqual(got, f.items) {
		t.Errorf("rejected reload changed Items (got %d entries, want %d)", len(got), len(f.items))
	}
	if got := f.rt.Engine().DisabledIDs(); !reflect.DeepEqual(got, f.disabled) {
		t.Errorf("rejected reload changed disabled IDs: got=%v want=%v", got, f.disabled)
	}
	f.assertOldBehavior(t)
}

func (f *reloadAtomicFixture) assertTargetBytes(t *testing.T, want string) {
	t.Helper()
	got, err := os.ReadFile(f.target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Errorf("target bytes changed: got=%q want=%q", got, want)
	}
}

func TestLegacyReloadAtomicBadSiblingHTTP(t *testing.T) {
	for _, operation := range []string{"reload", "put"} {
		for _, bad := range []string{"missing", "directory", "over_8MiB", "syntax", "mixed_valid_invalid"} {
			t.Run(operation+"/"+bad, func(t *testing.T) {
				f := newReloadAtomicFixture(t)
				switch bad {
				case "missing", "directory":
					if err := os.Remove(f.sibling); err != nil {
						t.Fatal(err)
					}
					if bad == "directory" {
						if err := os.Mkdir(f.sibling, 0700); err != nil {
							t.Fatal(err)
						}
					}
				case "over_8MiB":
					f.write(t, f.sibling, "#"+strings.Repeat("x", 8*1024*1024))
				case "syntax":
					f.write(t, f.sibling, `SecRule REQUEST_URI "@rx [" "id:9900066,phase:1,deny"`)
				case "mixed_valid_invalid":
					f.write(t, f.sibling, reloadAtomicRule("9900065", "/round60/partial")+"\n"+`SecRule REQUEST_URI "@rx [" "id:9900066,phase:1,deny"`)
				}
				method, endpoint := http.MethodPost, "/api/reload"
				if operation == "put" {
					method, endpoint = http.MethodPut, "/api/rules/file"
				}
				body := f.request(t, method, endpoint, f.target, reloadAtomicRule("9900063", "/round60/new-target"), f.rt.cfg.Admin.APIToken, http.StatusServiceUnavailable)
				lower := strings.ToLower(body)
				if strings.TrimSpace(body) == "" || strings.Contains(lower, `"status":"saved"`) || strings.Contains(lower, `"status":"reloaded"`) {
					t.Errorf("unavailable candidate must report explicit failure: %s", body)
				}
				f.assertUnchanged(t)
				f.assertTargetBytes(t, f.oldTarget)

				// The same instance must recover after every configured source is valid.
				if bad == "directory" {
					if err := os.Remove(f.sibling); err != nil {
						t.Fatal(err)
					}
				}
				f.write(t, f.target, reloadAtomicRule("9900063", "/round60/new-target"))
				f.write(t, f.sibling, reloadAtomicRule("9900064", "/round60/new-sibling"))
				f.request(t, http.MethodPost, "/api/reload", "", "", f.rt.cfg.Admin.APIToken, http.StatusOK)
				f.assertPublished(t, []string{"9900063", "9900064"}, f.stats.Rules-1)
				f.match(t, http.MethodGet, "/round60/new-target", "9900063", true)
				f.match(t, http.MethodGet, "/round60/new-sibling", "9900064", true)
				f.match(t, http.MethodGet, "/round60/old-target", "9900060", false)
				f.match(t, http.MethodGet, "/round60/old-sibling", "9900062", false)
			})
		}
	}
}

func (f *reloadAtomicFixture) assertPublished(t *testing.T, customIDs []string, ruleCount int) {
	t.Helper()
	stats := f.rt.Engine().Stats()
	if stats.Rules != ruleCount || len(stats.Errors) != 0 {
		t.Errorf("published rule set: got=%+v want %d rules with no errors", stats, ruleCount)
	}
	var gotIDs []string
	for _, item := range f.rt.Engine().Items("", "", 0) {
		if strings.HasPrefix(item.ID, "99000") {
			gotIDs = append(gotIDs, item.ID)
		}
	}
	// File names are ordered sibling before target by the engine.
	if len(gotIDs) != len(customIDs) {
		t.Errorf("custom rules=%v want exactly %v", gotIDs, customIDs)
	}
	for _, id := range customIDs {
		found := false
		for _, got := range gotIDs {
			found = found || got == id
		}
		if !found {
			t.Errorf("published custom rule %s missing: %v", id, gotIDs)
		}
	}
	if got := f.rt.Engine().DisabledIDs(); !reflect.DeepEqual(got, f.disabled) {
		t.Errorf("publication lost disabled IDs: got=%v want=%v", got, f.disabled)
	}
	builtins := ruleset.Load()
	for _, old := range f.items {
		if _, ok := builtins[old.File]; !ok {
			continue
		}
		found := false
		for _, item := range f.rt.Engine().Items("", "", 0) {
			found = found || reflect.DeepEqual(old, item)
		}
		if !found {
			t.Errorf("built-in rule changed or missing: %+v", old)
		}
	}
	f.match(t, http.MethodTrace, "/round60/builtin", "100001", true)
}

func TestLegacyReloadAtomicEmptyAndEmbeddedHTTP(t *testing.T) {
	for _, embedded := range []bool{false, true} {
		t.Run(fmt.Sprintf("embedded_config_%v", embedded), func(t *testing.T) {
			f := newReloadAtomicFixture(t)
			if embedded {
				// The existing v1 contract accepts configured embedded resource names.
				f.rt.cfg.Rules.Files = append(f.rt.cfg.Rules.Files, "10-protocol.conf")
			}
			f.request(t, http.MethodPut, "/api/rules/file", f.target, "", f.rt.cfg.Admin.APIToken, http.StatusOK)
			f.assertTargetBytes(t, "")
			f.assertPublished(t, []string{"9900062"}, f.stats.Rules-2)
			f.match(t, http.MethodGet, "/round60/old-target", "9900060", false)
			f.write(t, f.sibling, "# an intentionally empty operator rule set\n")
			f.request(t, http.MethodPost, "/api/reload", "", "", f.rt.cfg.Admin.APIToken, http.StatusOK)
			f.assertPublished(t, nil, f.stats.Rules-3)
			f.match(t, http.MethodGet, "/round60/old-sibling", "9900062", false)
		})
	}
}

func TestLegacyReloadAtomicRejectionsAndPathContractHTTP(t *testing.T) {
	f := newReloadAtomicFixture(t)
	valid := reloadAtomicRule("9900063", "/round60/new-target")
	f.request(t, http.MethodPost, "/api/reload", "", "", "", http.StatusUnauthorized)
	f.request(t, http.MethodPut, "/api/rules/file", f.target, valid, "", http.StatusUnauthorized)
	f.assertUnchanged(t)
	f.assertTargetBytes(t, f.oldTarget)
	invalid := valid + "\n" + `SecRule REQUEST_URI "@rx [" "id:9900066,phase:1,deny"`
	f.request(t, http.MethodPut, "/api/rules/file", f.target, invalid, f.rt.cfg.Admin.APIToken, http.StatusBadRequest)
	f.assertUnchanged(t)
	f.assertTargetBytes(t, f.oldTarget)
	for _, path := range []string{filepath.Join(t.TempDir(), "outside.conf"), filepath.Join(filepath.Dir(f.target), "wrong.txt")} {
		f.request(t, http.MethodPut, "/api/rules/file", path, valid, f.rt.cfg.Admin.APIToken, http.StatusBadRequest)
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("rejected path was created: %s (%v)", path, err)
		}
		f.assertUnchanged(t)
	}
	// safeRulePath permits an unconfigured .conf in the configured directory;
	// saving it must not implicitly add it to the active configured source list.
	extra := filepath.Join(filepath.Dir(f.target), "extra.conf")
	f.request(t, http.MethodPut, "/api/rules/file", extra, valid, f.rt.cfg.Admin.APIToken, http.StatusOK)
	data, err := os.ReadFile(extra)
	if err != nil || string(data) != valid {
		t.Fatalf("allowed unconfigured file was not saved: %q (%v)", data, err)
	}
	f.assertPublished(t, []string{"9900060", "9900061", "9900062"}, f.stats.Rules)
	f.assertOldBehavior(t)
	f.rt.cfg.Rules.Files = nil
	f.request(t, http.MethodPut, "/api/rules/file", f.target, valid, f.rt.cfg.Admin.APIToken, http.StatusBadRequest)
	f.assertTargetBytes(t, f.oldTarget)
}

func TestLegacyReloadAtomicCaseAliasHTTP(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows case alias")
	}
	f := newReloadAtomicFixture(t)
	alias := filepath.Join(filepath.Dir(f.target), "TARGET.conf")
	a, ae := os.Stat(f.target)
	b, be := os.Stat(alias)
	if ae != nil || be != nil || !os.SameFile(a, b) {
		t.Skip("case-sensitive directory")
	}
	next := reloadAtomicRule("9900063", "/round60/new-target")
	f.request(t, http.MethodPut, "/api/rules/file", alias, next, f.rt.cfg.Admin.APIToken, http.StatusOK)
	f.assertTargetBytes(t, next)
	f.assertPublished(t, []string{"9900063", "9900062"}, f.stats.Rules-1)
	f.match(t, http.MethodGet, "/round60/new-target", "9900063", true)
	f.match(t, http.MethodGet, "/round60/old-target", "9900060", false)
}

func TestLegacyReloadAtomicRelativeResourceHTTP(t *testing.T) {
	f := newReloadAtomicFixture(t)
	f.write(t, filepath.Join(filepath.Dir(f.target), "round60-phrases.txt"), "/round60/new-target\n")
	next := `SecRule REQUEST_URI "@pmFromFile round60-phrases.txt" "id:9900063,phase:1,deny,status:403,t:none"`
	f.request(t, http.MethodPut, "/api/rules/file", f.target, next, f.rt.cfg.Admin.APIToken, http.StatusOK)
	f.assertTargetBytes(t, next)
	f.match(t, http.MethodGet, "/round60/new-target", "9900063", true)
	f.match(t, http.MethodGet, "/round60/no-match", "9900063", false)
}
