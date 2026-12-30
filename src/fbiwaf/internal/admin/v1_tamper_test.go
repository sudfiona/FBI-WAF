package admin

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"fbiwaf/internal/config"
	"fbiwaf/internal/rules"
	"fbiwaf/internal/site"
)

func newTamperAPITest(t *testing.T) (*Server, *site.Runtime, *config.Config) {
	t.Helper()
	t.Setenv("FBIWAF_DATA_DIR", t.TempDir())
	c := config.Default()
	c.Admin.APIToken = strings.Repeat("tamper-api-token-", 3)
	c.Admin.AllowPlain = true
	c.Sites = []config.Site{
		{ID: "stable-id", Name: "alias-name", Upstream: "http://127.0.0.1:1", Domains: []string{"demo.test"}, Tamper: true},
		{ID: "disabled", Name: "disabled", Upstream: "http://127.0.0.1:1", Domains: []string{"disabled.test"}},
	}
	rt := site.New(c, rules.New(rules.Options{}), nil)
	t.Cleanup(rt.Fusion().Close)
	return New(rt, c, filepath.Join(t.TempDir(), "config.json")), rt, c
}

func TestV1TamperUnavailableAndReloadConcurrency(t *testing.T) {
	s, rt, c := newTamperAPITest(t)
	path := "/api/v1/sites/stable-id/tamper/baselines"
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := 0; n < 10; n++ {
				w := requestV1(s, "POST", path, `{"path":"/index.html","content":"approved"}`, c.Admin.APIToken, nil)
				if w.Code != 200 {
					t.Errorf("concurrent approval status %d", w.Code)
				}
				w = requestV1(s, "GET", path, "", c.Admin.APIToken, nil)
				if w.Code != 200 {
					t.Errorf("concurrent snapshot status %d", w.Code)
				}
			}
		}()
	}
	for n := 0; n < 10; n++ {
		rt.Reload(c)
	}
	wg.Wait()
	before := requestV1(s, "GET", path, "", c.Admin.APIToken, nil)
	rt.Reload(c)
	after := requestV1(s, "GET", path, "", c.Admin.APIToken, nil)
	if before.Body.String() != after.Body.String() {
		t.Fatal("reload lost committed snapshot")
	}
	sum := sha256.Sum256([]byte("stable-id"))
	file := filepath.Join(os.Getenv("FBIWAF_DATA_DIR"), "tamper-site-"+hex.EncodeToString(sum[:])+".json")
	if err := os.WriteFile(file, []byte(`{"invalid":"invalid"}`), 0600); err != nil {
		t.Fatal(err)
	}
	rt.Reload(c)
	assertEnvelope(t, requestV1(s, "GET", path, "", c.Admin.APIToken, nil), 503)
	assertEnvelope(t, requestV1(s, "POST", path, `{"path":"/a","content":"secret"}`, c.Admin.APIToken, nil), 503)
	assertEnvelope(t, requestV1(s, "GET", "/api/v1/sites/unknown/tamper/baselines", "", c.Admin.APIToken, nil), 404)
}

func TestV1TamperApprovalSurvivesRuntimeRestart(t *testing.T) {
	s, _, c := newTamperAPITest(t)
	path := "/api/v1/sites/stable-id/tamper/baselines"
	secret := "sensitive-body-DO-NOT-RETURN"
	input, _ := json.Marshal(map[string]string{"path": "/index.html", "content": secret})
	w := requestV1(s, "POST", path, string(input), c.Admin.APIToken, nil)
	assertEnvelope(t, w, 200)
	if strings.Contains(w.Body.String(), secret) {
		t.Fatal("response exposed content")
	}
	sum := sha256.Sum256([]byte(secret))
	if !strings.Contains(w.Body.String(), hex.EncodeToString(sum[:])) {
		t.Fatal("approval omitted hash")
	}
	before := requestV1(s, "GET", path, "", c.Admin.APIToken, nil)
	assertEnvelope(t, before, 200)
	files, err := filepath.Glob(filepath.Join(os.Getenv("FBIWAF_DATA_DIR"), "tamper-site-*.json"))
	if err != nil || len(files) != 1 {
		t.Fatalf("durable baseline files: %v %v", files, err)
	}
	raw, err := os.ReadFile(files[0])
	if err != nil || strings.Contains(string(raw), secret) {
		t.Fatalf("baseline content storage: %v", err)
	}
	rt2 := site.New(c, rules.New(rules.Options{}), nil)
	t.Cleanup(rt2.Fusion().Close)
	after := requestV1(New(rt2, c, ""), "GET", path, "", c.Admin.APIToken, nil)
	assertEnvelope(t, after, 200)
	if before.Body.String() != after.Body.String() {
		t.Fatalf("restart changed metadata: %s / %s", before.Body, after.Body)
	}
	// Force rename failure using a nonempty directory at the committed filename.
	backup := files[0] + ".backup"
	if err := os.Rename(files[0], backup); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(files[0], 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(files[0], "block"), []byte("block"), 0600); err != nil {
		t.Fatal(err)
	}
	w = requestV1(s, "POST", path, `{"path":"/index.html","content":"new-sensitive-body"}`, c.Admin.APIToken, nil)
	assertEnvelope(t, w, 500)
	if strings.Contains(w.Body.String(), "new-sensitive-body") {
		t.Fatal("failure exposed content")
	}
	unchanged := requestV1(s, "GET", path, "", c.Admin.APIToken, nil)
	if before.Body.String() != unchanged.Body.String() {
		t.Fatal("disk failure changed live baseline")
	}
	old, err := os.ReadFile(backup)
	if err != nil || string(old) != string(raw) {
		t.Fatal("disk failure changed previous baseline")
	}
}

func TestV1TamperBoundaries(t *testing.T) {
	s, rt, c := newTamperAPITest(t)
	path := "/api/v1/sites/stable-id/tamper/baselines"
	for _, tc := range []struct {
		method, path, body string
		status             int
	}{
		{"GET", "/api/v1/sites/alias-name/tamper/baselines", "", 404},
		{"POST", "/api/v1/sites/alias-name/tamper/baselines", `{"path":"/a","content":"x"}`, 404},
		{"GET", "/api/v1/sites/missing/tamper/baselines", "", 404},
		{"GET", "/api/v1/sites/disabled/tamper/baselines", "", 200},
		{"POST", "/api/v1/sites/disabled/tamper/baselines", `{"path":"/a","content":"x"}`, 409},
		{"DELETE", path, "", 405},
		{"POST", path, `{"path":"/a"}`, 400},
		{"POST", path, `{"path":"/../a","content":"x"}`, 400},
		{"POST", path, `{"path":"/a","content":"x","url":"http://127.0.0.1"}`, 400},
		{"POST", path, `{"path":"/a","content":"x"} {}`, 400},
		{"POST", path, `{"path":"/a","content":"` + strings.Repeat("x", MaxBodyBytes) + `"}`, 413},
		{"GET", path + "?limit=1001", "", 400},
	} {
		t.Run(tc.method+tc.path+tc.body[:min(len(tc.body), 40)], func(t *testing.T) {
			assertEnvelope(t, requestV1(s, tc.method, tc.path, tc.body, c.Admin.APIToken, nil), tc.status)
		})
	}
	assertEnvelope(t, requestV1(s, "POST", path, `{"path":"/a","content":"x"}`, "", nil), 401)
	r := httptest.NewRequest("POST", path, strings.NewReader(`{"path":"/a","content":"x"}`))
	r.Header.Set("Authorization", "Bearer "+c.Admin.APIToken)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "https://other.test")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	assertEnvelope(t, w, 403)
	for _, p := range []string{"/b", "/a"} {
		b, _ := json.Marshal(map[string]string{"path": p, "content": ""})
		assertEnvelope(t, requestV1(s, "POST", path, string(b), c.Admin.APIToken, nil), 200)
	}
	w = requestV1(s, "GET", path+"?limit=1", "", c.Admin.APIToken, nil)
	assertEnvelope(t, w, 200)
	if !strings.Contains(w.Body.String(), `"truncated":true`) || strings.Contains(w.Body.String(), `"path":"/b"`) {
		t.Fatal("list cap/order failed")
	}
	// Reload publishes a disabled runtime; subsequent approval must fail.
	next := *c
	next.Sites = append([]config.Site(nil), c.Sites...)
	next.Sites[0].Tamper = false
	rt.Reload(&next)
	assertEnvelope(t, requestV1(s, "POST", path, `{"path":"/a","content":"x"}`, c.Admin.APIToken, nil), 409)
	next.Admin.ManagementAllowedCIDR = []string{"192.0.2.0/24"}
	assertEnvelope(t, requestV1(s, "GET", path, "", c.Admin.APIToken, nil), 403)
}
