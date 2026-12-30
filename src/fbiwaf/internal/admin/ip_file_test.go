package admin

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"fbiwaf/internal/tx"
)

// Exercise authenticated HTTP writes, persisted state, and live REMOTE_ADDR matching.
func TestV1IPFileHTTP(t *testing.T) {
	s, rt := newV1Test(t)
	dir := t.TempDir()
	for name, data := range map[string]string{
		"base.conf":     "# IP file API rules\n",
		"data.txt":      "# ignored\n198.51.100.9, 203.0.113.0/24 # inline comment\n2001:db8:43::9\t2001:db8:44::/48\n",
		"updated.txt":   "192.0.2.0/24,2001:db8:45::/48\n",
		"bad-ip.txt":    "198.51.100.9\n999.1.2.3\n",
		"bad-v6.txt":    "198.51.100.9\n2001:db8::xyz\n",
		"bad-cidr.txt":  "198.51.100.9\n203.0.113.0/33\n",
		"bad-range.txt": "198.51.100.9\n198.51.100.1-198.51.100.20\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "ip-directory"), 0700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outside, []byte("198.51.100.9\n"), 0600); err != nil {
		t.Fatal(err)
	}
	rt.cfg.Rules.Files = []string{filepath.Join(dir, "base.conf")}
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
	rule := func(id, reference string) string {
		return fmt.Sprintf(`SecRule REMOTE_ADDR "@ipMatchFromFile %s" "id:%s,phase:1,deny,status:403,t:none"`, reference, id)
	}
	match := func(address string, want bool) {
		t.Helper()
		transaction := tx.New()
		req := httptest.NewRequest(http.MethodGet, "http://example.test/round43", nil)
		req.RemoteAddr = address
		if err := transaction.Populate(req, "demo", "", nil, 1024); err != nil {
			t.Fatal(err)
		}
		rt.Engine().Detect(transaction, 1, nil)
		found := false
		for _, finding := range transaction.Findings() {
			found = found || finding.RuleID == "1000343"
		}
		if found != want {
			t.Errorf("address=%q managed IP rule matched=%v want=%v findings=%+v", address, found, want, transaction.Findings())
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
	valid := rule("1000343", "data.txt")
	request(t, http.MethodPost, "/api/v1/rules", "1000343", valid, "", http.StatusUnauthorized)
	request(t, http.MethodPost, "/api/v1/rules", "1000343", valid, token, http.StatusOK)
	match("198.51.100.9:1234", true)
	match("198.51.100.10:1234", false)
	match("203.0.113.19:1234", true)
	match("203.0.114.19:1234", false)
	match("[2001:db8:43::9]:1234", true)
	match("[2001:db8:43::10]:1234", false)
	match("[2001:db8:44::abcd]:1234", true)
	match("[2001:db8:45::9]:1234", false)
	if got := readDir()[filepath.Join(dir, "v1-1000343.conf")]; got != valid {
		t.Fatalf("IP file create not persisted: %q", got)
	}
	escape, err := filepath.Rel(dir, outside)
	if err != nil {
		t.Fatal(err)
	}
	for index, tc := range []struct{ name, reference string }{
		{"malformed-ip", "bad-ip.txt"},
		{"malformed-ipv6", "bad-v6.txt"},
		{"malformed-prefix", "bad-cidr.txt"},
		{"unsupported-range", "bad-range.txt"},
		{"missing", "missing.txt"},
		{"escape", filepath.ToSlash(escape)},
		{"absolute", filepath.ToSlash(outside)},
		{"https", "https://example.invalid/ips.txt"},
		{"directory", "ip-directory"},
	} {
		for _, method := range []string{http.MethodPost, http.MethodPut} {
			t.Run(tc.name+"/"+method, func(t *testing.T) {
				id, path := fmt.Sprint(1000344+index), "/api/v1/rules"
				if method == http.MethodPut {
					id, path = "1000343", "/api/v1/rules/1000343"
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
				response := request(t, method, path, id, rule(id, tc.reference), token, http.StatusBadRequest)
				if !strings.Contains(response, "invalid rule syntax") {
					t.Errorf("expected explicit IP file syntax rejection: %s", response)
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
					t.Error("rejected IP file changed files, persisted config, runtime config, or active engine")
				}
				match("198.51.100.9:1234", true)
				match("198.51.100.10:1234", false)
			})
		}
	}
	updated := rule("1000343", "updated.txt")
	request(t, http.MethodPut, "/api/v1/rules/1000343", "1000343", updated, "", http.StatusUnauthorized)
	match("198.51.100.9:1234", true)
	request(t, http.MethodPut, "/api/v1/rules/1000343", "1000343", updated, token, http.StatusOK)
	match("192.0.2.9:1234", true)
	match("[2001:db8:45::9]:1234", true)
	match("198.51.100.9:1234", false)
	match("[2001:db8:44::9]:1234", false)
	if got := readDir()[filepath.Join(dir, "v1-1000343.conf")]; got != updated {
		t.Fatalf("IP file update not persisted: %q", got)
	}
}
