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

// Exercise the authenticated API over a real HTTP listener, including the
// persistence and live-engine boundary reached by v1SaveManagedRule.
func TestV1RegexLoadValidationHTTP(t *testing.T) {
	s, rt := newV1Test(t)
	dir := t.TempDir()
	base := filepath.Join(dir, "base.conf")
	if err := os.WriteFile(base, []byte("# operator rules\n"), 0600); err != nil {
		t.Fatal(err)
	}
	rt.cfg.Rules.Files = []string{base}
	server := httptest.NewServer(s.Handler())
	t.Cleanup(server.Close)
	client := server.Client()
	request := func(t *testing.T, method, path, id, content, token string, want int) string {
		t.Helper()
		payload := map[string]string{"content": content}
		if method == http.MethodPost {
			payload["id"] = id
		}
		body, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequest(method, server.URL+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		data, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		if res.StatusCode != want {
			t.Fatalf("%s %s: status=%d want=%d body=%s", method, path, res.StatusCode, want, data)
		}
		return string(data)
	}
	rule := func(id, operator string) string {
		return fmt.Sprintf(`SecRule REQUEST_URI "%s" "id:%s,phase:1,deny,status:403,t:none"`, operator, id)
	}
	match := func(uri, id string, want bool) {
		t.Helper()
		transaction := tx.New()
		if err := transaction.Populate(httptest.NewRequest(http.MethodGet, "http://example.test"+uri, nil), "demo", "", nil, 1024); err != nil {
			t.Fatal(err)
		}
		rt.Engine().Detect(transaction, 1, nil)
		found := false
		for _, finding := range transaction.Findings() {
			found = found || finding.RuleID == id
		}
		if found != want {
			t.Fatalf("uri=%q rule=%s matched=%v want=%v findings=%+v", uri, id, found, want, transaction.Findings())
		}
	}
	token := rt.cfg.Admin.APIToken
	valid := rule("1000040", "@rx ^/round40/[0-9]+$")
	request(t, http.MethodPost, "/api/v1/rules", "1000040", valid, "", http.StatusUnauthorized)
	request(t, http.MethodPost, "/api/v1/rules", "1000040", valid, token, http.StatusOK)
	match("/round40/123", "1000040", true)
	match("/round40/nope", "1000040", false)

	readDir := func() map[string]string {
		t.Helper()
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		out := make(map[string]string)
		for _, entry := range entries {
			data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
			if err != nil {
				t.Fatal(err)
			}
			out[entry.Name()] = string(data)
		}
		return out
	}
	for index, tc := range []struct{ name, operator string }{
		{"rx", "@rx ["},
		{"bare", "["},
		{"negated_rx", "!@rx ["},
		{"rxglobal", "@rxglobal ["},
		{"PCRE_lookahead", "@rx ^/round40/(?=123)123$"},
		{"chain_child", "chain"},
	} {
		for _, operation := range []string{"create", "update"} {
			t.Run(tc.name+"/"+operation, func(t *testing.T) {
				id, method, path := fmt.Sprint(1000041+index), http.MethodPost, "/api/v1/rules"
				if operation == "update" {
					id, method, path = "1000040", http.MethodPut, "/api/v1/rules/1000040"
				}
				content := rule(id, tc.operator)
				if tc.name == "chain_child" {
					content = fmt.Sprintf("SecRule REQUEST_URI \"@contains round40\" \"id:%s,phase:1,deny,chain\"\nSecRule REQUEST_URI \"@rx [\" \"t:none\"", id)
				}
				beforeFiles := readDir()
				beforeDisk, err := os.ReadFile(s.path)
				if err != nil {
					t.Fatal(err)
				}
				beforeConfig, _ := json.Marshal(rt.Config())
				beforeItems := rt.Engine().Items("", "", 0)
				response := request(t, method, path, id, content, token, http.StatusBadRequest)
				if !strings.Contains(response, "invalid rule syntax") {
					t.Fatalf("expected explicit syntax rejection: %s", response)
				}
				afterDisk, err := os.ReadFile(s.path)
				if err != nil {
					t.Fatal(err)
				}
				afterConfig, _ := json.Marshal(rt.Config())
				if !reflect.DeepEqual(beforeFiles, readDir()) || !bytes.Equal(beforeDisk, afterDisk) || !bytes.Equal(beforeConfig, afterConfig) || !reflect.DeepEqual(beforeItems, rt.Engine().Items("", "", 0)) {
					t.Fatal("rejected regex changed files, persisted config, runtime config, or active engine")
				}
				match("/round40/123", "1000040", true)
				match("/round40/nope", "1000040", false)
			})
		}
	}
	updated := rule("1000040", "@rxglobal ^/updated/(cat|dog)$")
	request(t, http.MethodPut, "/api/v1/rules/1000040", "1000040", updated, token, http.StatusOK)
	match("/updated/cat", "1000040", true)
	match("/updated/cow", "1000040", false)
	match("/round40/123", "1000040", false)
	if got := readDir()["v1-1000040.conf"]; got != updated {
		t.Fatalf("valid RE2 update not persisted: %q", got)
	}
}
