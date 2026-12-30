package admin

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"fbiwaf/internal/tx"
)

// Exercise the real authenticated HTTP boundary, persisted files, and live engine.
func TestV1PhraseFileHTTP(t *testing.T) {
	s, rt := newV1Test(t)
	dir := t.TempDir()
	base := filepath.Join(dir, "base.conf")
	for name, data := range map[string]string{
		"base.conf":   "# phrase file API rules\n",
		"data.txt":    "# ignored comment\n\n/round42/blocked\n/round42/a.b\n/round42/two words\n",
		"updated.txt": "/round42/updated\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "phrases-dir"), 0700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outside, []byte("/round42/blocked\n"), 0600); err != nil {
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
	match := func(uri string, want bool) {
		t.Helper()
		transaction := tx.New()
		if err := transaction.Populate(httptest.NewRequest(http.MethodGet, "http://example.test"+uri, nil), "demo", "", nil, 1024); err != nil {
			t.Fatal(err)
		}
		rt.Engine().Detect(transaction, 1, nil)
		found := false
		for _, finding := range transaction.Findings() {
			found = found || finding.RuleID == "1000242"
		}
		if found != want {
			t.Errorf("uri=%q managed phrase rule matched=%v want=%v findings=%+v", uri, found, want, transaction.Findings())
		}
	}
	readDir := func() map[string]string {
		t.Helper()
		out := make(map[string]string)
		err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() {
				out[path] = "directory"
				return nil
			}
			data, err := os.ReadFile(path)
			if err == nil {
				out[path] = string(data)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	token := rt.cfg.Admin.APIToken
	valid := rule("1000242", "@pmFromFile data.txt")
	request(t, http.MethodPost, "/api/v1/rules", "1000242", valid, "", http.StatusUnauthorized)
	request(t, http.MethodPost, "/api/v1/rules", "1000242", valid, token, http.StatusOK)
	match("/ROUND42/BLOCKED", true)
	match("/round42/a.b", true)
	match("/round42/axb", false)
	match("/round42/two%20words", true)
	match("/round42/two", false)
	match("/round42/words", false)
	match("/round42/clean", false)
	if got := readDir()[filepath.Join(dir, "v1-1000242.conf")]; got != valid {
		t.Fatalf("phrase file create not persisted: %q", got)
	}

	escape, err := filepath.Rel(dir, outside)
	if err != nil {
		t.Fatal(err)
	}
	for index, tc := range []struct{ name, reference string }{
		{"missing", "missing.txt"},
		{"escape", filepath.ToSlash(escape)},
		{"absolute", filepath.ToSlash(outside)},
		{"https", "https://example.invalid/phrases.txt"},
		{"directory", "phrases-dir"},
	} {
		for _, method := range []string{http.MethodPost, http.MethodPut} {
			t.Run(tc.name+"/"+method, func(t *testing.T) {
				id, path := fmt.Sprint(1000243+index), "/api/v1/rules"
				if method == http.MethodPut {
					id, path = "1000242", "/api/v1/rules/1000242"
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
				response := request(t, method, path, id, rule(id, "@pmf "+tc.reference), token, http.StatusBadRequest)
				if !strings.Contains(response, "invalid rule syntax") {
					t.Errorf("expected explicit file-reference syntax rejection: %s", response)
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
					t.Error("rejected phrase reference changed files, persisted config, runtime config, or active engine")
				}
				match("/round42/blocked", true)
				match("/round42/clean", false)
			})
		}
	}
	updated := rule("1000242", "@PMF updated.txt")
	request(t, http.MethodPut, "/api/v1/rules/"+url.PathEscape("1000242"), "1000242", updated, token, http.StatusOK)
	match("/round42/UPDATED", true)
	match("/round42/blocked", false)
	if got := readDir()[filepath.Join(dir, "v1-1000242.conf")]; got != updated {
		t.Fatalf("phrase alias update not persisted: %q", got)
	}
}
