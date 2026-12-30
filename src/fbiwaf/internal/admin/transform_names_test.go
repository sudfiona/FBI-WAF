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
	"strings"
	"testing"

	"fbiwaf/internal/tx"
)

const transformNamesRuleID = "10001440"

// Exercise actual authenticated HTTP requests and keep each rejected mutation isolated.
func TestV1TransformNamesHTTP(t *testing.T) {
	rule := func(id, uri, transforms string) string {
		return fmt.Sprintf(`SecRule REQUEST_URI "@contains %s" "id:%s,phase:1,deny,status:403,%s"`, uri, id, transforms)
	}
	valid := rule(transformNamesRuleID, "/round44/blocked", "t:NoNe,t:LoWeRcAsE")

	t.Run("valid_mixed_case_create_update_and_unauthorized", func(t *testing.T) {
		f := newTransformNamesHTTPFixture(t)
		before := f.snapshot(t)
		f.request(t, http.MethodPost, "/api/v1/rules", transformNamesRuleID, valid, "", http.StatusUnauthorized)
		f.assertUnchanged(t, before)
		f.request(t, http.MethodPost, "/api/v1/rules", transformNamesRuleID, valid, f.token, http.StatusOK)
		f.assertMatch(t, "/round44/BLOCKED", true)
		f.assertMatch(t, "/round44/clean", false)
		updated := rule(transformNamesRuleID, "/ROUND44/UPDATED", "T:nOnE,T:UpPeRcAsE")
		before = f.snapshot(t)
		f.request(t, http.MethodPut, "/api/v1/rules/"+transformNamesRuleID, transformNamesRuleID, updated, "", http.StatusUnauthorized)
		f.assertUnchanged(t, before)
		f.assertMatch(t, "/round44/BLOCKED", true)
		f.request(t, http.MethodPut, "/api/v1/rules/"+transformNamesRuleID, transformNamesRuleID, updated, f.token, http.StatusOK)
		f.assertMatch(t, "/round44/updated", true)
		f.assertMatch(t, "/round44/blocked", false)
		if got := f.snapshot(t).files["v1-"+transformNamesRuleID+".conf"]; got != updated {
			t.Errorf("valid mixed-case transform update not persisted: %q", got)
		}
	})

	for index, tc := range []struct{ name, transforms string }{
		{"unknown", "t:unknown"},
		{"typo", "t:lowercsae"},
		{"empty", "t:"},
		{"missing_colon", "t"},
		{"none_then_unknown", "t:none,t:unknown"},
		{"unknown_then_none", "t:unknown,t:none"},
		{"chain_child", "t:unknown"},
		{"secaction", "t:unknown"},
	} {
		for _, operation := range []string{"create", "update"} {
			t.Run(tc.name+"/"+operation, func(t *testing.T) {
				f := newTransformNamesHTTPFixture(t)
				f.request(t, http.MethodPost, "/api/v1/rules", transformNamesRuleID, valid, f.token, http.StatusOK)
				f.assertMatch(t, "/round44/BLOCKED", true)
				f.assertMatch(t, "/round44/clean", false)
				id, method, path := fmt.Sprint(10001441+index), http.MethodPost, "/api/v1/rules"
				if operation == "update" {
					id, method, path = transformNamesRuleID, http.MethodPut, "/api/v1/rules/"+transformNamesRuleID
				}
				content := rule(id, "/round44/replacement", tc.transforms)
				if tc.name == "chain_child" {
					content = fmt.Sprintf("SecRule REQUEST_URI \"@contains /round44/replacement\" \"id:%s,phase:1,deny,chain,t:none\"\nSecRule REQUEST_URI \"@contains /round44/replacement\" \"t:unknown\"", id)
				}
				if tc.name == "secaction" {
					content = fmt.Sprintf(`SecAction "id:%s,phase:1,pass,nolog,t:unknown"`, id)
				}
				before := f.snapshot(t)
				response := f.request(t, method, path, id, content, f.token, http.StatusBadRequest)
				if !strings.Contains(response, "invalid rule syntax") || !strings.Contains(strings.ToLower(response), "transform") {
					t.Errorf("expected explicit transform syntax rejection: %s", response)
				}
				f.assertUnchanged(t, before)
				f.assertMatch(t, "/round44/BLOCKED", true)
				f.assertMatch(t, "/round44/clean", false)
				f.assertMatch(t, "/round44/replacement", false)
			})
		}
	}
}

type transformNamesHTTPFixture struct {
	s      *Server
	rt     *v1TestRuntime
	server *httptest.Server
	dir    string
	token  string
}

type transformNamesSnapshot struct {
	files               map[string]string
	disk, config, items []byte
}

func newTransformNamesHTTPFixture(t *testing.T) *transformNamesHTTPFixture {
	t.Helper()
	s, rt := newV1Test(t)
	dir := t.TempDir()
	base := filepath.Join(dir, "base.conf")
	if err := os.WriteFile(base, []byte("# transform names\n"), 0600); err != nil {
		t.Fatal(err)
	}
	rt.cfg.Rules.Files = []string{base}
	server := httptest.NewServer(s.Handler())
	t.Cleanup(server.Close)
	return &transformNamesHTTPFixture{s: s, rt: rt, server: server, dir: dir, token: rt.cfg.Admin.APIToken}
}

func (f *transformNamesHTTPFixture) request(t *testing.T, method, path, id, content, token string, want int) string {
	t.Helper()
	payload := map[string]string{"content": content}
	if method == http.MethodPost {
		payload["id"] = id
	}
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(method, f.server.URL+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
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
	t.Logf("%s %s: status=%d want=%d body=%s", method, path, res.StatusCode, want, data)
	if res.StatusCode != want {
		t.Errorf("%s %s: status=%d want=%d body=%s", method, path, res.StatusCode, want, data)
	}
	return string(data)
}

func (f *transformNamesHTTPFixture) snapshot(t *testing.T) transformNamesSnapshot {
	t.Helper()
	out := transformNamesSnapshot{files: make(map[string]string)}
	entries, err := os.ReadDir(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		data, err := os.ReadFile(filepath.Join(f.dir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		out.files[entry.Name()] = string(data)
	}
	out.disk, err = os.ReadFile(f.s.path)
	if err != nil {
		t.Fatal(err)
	}
	out.config, err = json.Marshal(f.rt.Config())
	if err != nil {
		t.Fatal(err)
	}
	out.items, err = json.Marshal(f.rt.Engine().Items("", "", 0))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func (f *transformNamesHTTPFixture) assertUnchanged(t *testing.T, before transformNamesSnapshot) {
	t.Helper()
	after := f.snapshot(t)
	files := reflect.DeepEqual(before.files, after.files)
	disk, config, items := bytes.Equal(before.disk, after.disk), bytes.Equal(before.config, after.config), bytes.Equal(before.items, after.items)
	t.Logf("preserved: files=%v config_disk=%v runtime_config=%v active_items=%v", files, disk, config, items)
	if !files || !disk || !config || !items {
		t.Error("rejected transform changed rule files, persisted config, runtime config, or active engine items")
	}
}

func (f *transformNamesHTTPFixture) assertMatch(t *testing.T, uri string, want bool) {
	t.Helper()
	transaction := tx.New()
	if err := transaction.Populate(httptest.NewRequest(http.MethodGet, "http://example.test"+uri, nil), "demo", "", nil, 1024); err != nil {
		t.Fatal(err)
	}
	f.rt.Engine().Detect(transaction, 1, nil)
	found := false
	for _, finding := range transaction.Findings() {
		found = found || finding.RuleID == transformNamesRuleID
	}
	if found != want {
		t.Errorf("uri=%q existing managed rule matched=%v want=%v findings=%+v", uri, found, want, transaction.Findings())
	}
}
