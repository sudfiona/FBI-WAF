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

// Test the authenticated managed-rule HTTP boundary and its atomic rejection contract.
func TestV1OperatorNamesHTTP(t *testing.T) {
	s, rt := newV1Test(t)
	dir := t.TempDir()
	base := filepath.Join(dir, "base.conf")
	if err := os.WriteFile(base, []byte("# operator names\n"), 0600); err != nil {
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
			t.Errorf("%s %s: status=%d want=%d body=%s", method, path, res.StatusCode, want, data)
		}
		return string(data)
	}
	rule := func(id, operator string) string {
		return fmt.Sprintf(`SecRule REQUEST_URI "%s" "id:%s,phase:1,deny,status:403,t:none"`, operator, id)
	}
	match := func(uri string, want bool) {
		t.Helper()
		transaction := tx.New()
		if err := transaction.Populate(httptest.NewRequest(http.MethodGet, "http://example.test"+uri, nil), "demo", "", nil, 1024); err != nil {
			t.Fatal(err)
		}
		rt.Engine().Detect(transaction, 1, nil)
		found := false
		for _, finding := range transaction.Findings() {
			found = found || finding.RuleID == "1000141"
		}
		if found != want {
			t.Errorf("uri=%q managed rule matched=%v want=%v findings=%+v", uri, found, want, transaction.Findings())
		}
	}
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
	token := rt.cfg.Admin.APIToken
	valid := rule("1000141", "@Contains /round41/blocked")
	request(t, http.MethodPost, "/api/v1/rules", "1000141", valid, "", http.StatusUnauthorized)
	request(t, http.MethodPost, "/api/v1/rules", "1000141", valid, token, http.StatusOK)
	match("/round41/blocked", true)
	match("/round41/clean", false)

	for index, tc := range []struct{ name, operator string }{
		{"typo", "@contians /round41/blocked"},
		{"unknown", "@unknown /round41/blocked"},
		{"negated_unknown", "!@unknown /round41/blocked"},
		{"empty", "@"},
		{"negated_empty", "!@"},
		{"geo_placeholder", "@geoLookup /round41/blocked"},
		{"cc_placeholder", "@verifyCC /round41/blocked"},
		{"word_placeholder", "@beginsWithWord /round41/blocked"},
		{"unknown_tab", "@unknown\t/round41/blocked"},
		{"chain_child", "@unknown /round41/blocked"},
	} {
		for _, operation := range []string{"create", "update"} {
			t.Run(tc.name+"/"+operation, func(t *testing.T) {
				id, method, path := fmt.Sprint(1000142+index), http.MethodPost, "/api/v1/rules"
				if operation == "update" {
					id, method, path = "1000141", http.MethodPut, "/api/v1/rules/1000141"
				}
				content := rule(id, tc.operator)
				if tc.name == "chain_child" {
					content = fmt.Sprintf("SecRule REQUEST_URI \"@contains /round41/blocked\" \"id:%s,phase:1,deny,chain\"\nSecRule REQUEST_URI \"!@unknown /round41/blocked\" \"t:none\"", id)
				}
				beforeFiles := readDir()
				beforeDisk, err := os.ReadFile(s.path)
				if err != nil {
					t.Fatal(err)
				}
				beforeConfig, err := json.Marshal(rt.Config())
				if err != nil {
					t.Fatal(err)
				}
				beforeItems := rt.Engine().Items("", "", 0)
				response := request(t, method, path, id, content, token, http.StatusBadRequest)
				if !strings.Contains(response, "invalid rule syntax") {
					t.Errorf("expected explicit syntax rejection: %s", response)
				}
				afterDisk, err := os.ReadFile(s.path)
				if err != nil {
					t.Fatal(err)
				}
				afterConfig, err := json.Marshal(rt.Config())
				if err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(beforeFiles, readDir()) || !bytes.Equal(beforeDisk, afterDisk) || !bytes.Equal(beforeConfig, afterConfig) || !reflect.DeepEqual(beforeItems, rt.Engine().Items("", "", 0)) {
					t.Error("rejected operator changed files, persisted config, runtime config, or active engine")
				}
				match("/round41/blocked", true)
				match("/round41/clean", false)
			})
		}
	}
	updated := rule("1000141", "@CONTAINS /round41/updated")
	request(t, http.MethodPut, "/api/v1/rules/1000141", "1000141", updated, token, http.StatusOK)
	match("/round41/updated", true)
	match("/round41/blocked", false)
	if got := readDir()["v1-1000141.conf"]; got != updated {
		t.Fatalf("valid uppercase Contains update not persisted: %q", got)
	}
}
