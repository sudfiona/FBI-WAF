package admin

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"fbiwaf/internal/subscribe"
	"fbiwaf/internal/update"
)

type candidateAPIFeed struct {
	version string
	body    string
}

type candidateAPITest struct {
	server   *httptest.Server
	feed     atomic.Value
	requests atomic.Int64
	payloads atomic.Int64
	up       *update.Updater
	rt       *v1TestRuntime
	readOnly string
	root     string
}

func newCandidateAPITest(t *testing.T, onApplied func(update.Result) error) *candidateAPITest {
	t.Helper()
	s, rt, auditor, _ := newIdentityTest(t)
	f := &candidateAPITest{rt: rt, readOnly: auditor, root: filepath.Join(t.TempDir(), "updates")}
	f.feed.Store(candidateAPIFeed{version: "2026.12.20-1", body: "candidate A rules\n"})
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.requests.Add(1)
		current := f.feed.Load().(candidateAPIFeed)
		if r.URL.Path == "/payload" {
			f.payloads.Add(1)
			_, _ = io.WriteString(w, current.body)
			return
		}
		if r.URL.Path != "/manifest" {
			http.NotFound(w, r)
			return
		}
		sum := sha256.Sum256([]byte(current.body))
		_ = json.NewEncoder(w).Encode(subscribe.Manifest{Version: current.version, GeneratedAt: time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC), Channel: "stable", Items: []subscribe.Item{{ID: "rules.conf", Kind: subscribe.KindRules, URL: "payload", SHA256: hex.EncodeToString(sum[:]), Size: int64(len(current.body))}}})
	}))
	t.Cleanup(feed.Close)
	var err error
	f.up, err = update.New(update.Options{Root: f.root, Manifest: feed.URL + "/manifest?secret=feed-secret", Retries: 1, OnApplied: onApplied})
	if err != nil {
		t.Fatal(err)
	}
	s.SetUpdater(f.up)
	f.server = httptest.NewServer(s.Handler())
	t.Cleanup(f.server.Close)
	return f
}

func (f *candidateAPITest) request(t *testing.T, method, path, body, token string, headers map[string]string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, f.server.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	} else {
		req.SetBasicAuth(f.rt.cfg.Admin.User, f.rt.cfg.Admin.Password)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	resp, err := f.server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("missing no-store")
	}
	return resp.StatusCode, string(b)
}

func candidateAPIObject(t *testing.T, status int, body string, want int) map[string]any {
	t.Helper()
	if status != want {
		t.Fatalf("status=%d want=%d body=%s", status, want, body)
	}
	// Legacy management failures intentionally retain their text HTTP errors.
	if want == http.StatusConflict {
		return nil
	}
	var value map[string]any
	if err := json.Unmarshal([]byte(body), &value); err != nil {
		t.Fatal(err)
	}
	return value
}

func (f *candidateAPITest) stage(t *testing.T) string {
	t.Helper()
	status, body := f.request(t, "POST", "/api/subscribe/stage", "{}", "", nil)
	obj := candidateAPIObject(t, status, body, 200)
	candidate, ok := obj["candidate"].(map[string]any)
	if !ok || obj["status"] != "staged" || obj["updated"] != false {
		t.Fatalf("bad staged response %s", body)
	}
	assertCandidateAPISafe(t, candidate)
	digest, _ := candidate["digest"].(string)
	if len(digest) != 64 {
		t.Fatalf("bad digest %q", digest)
	}
	return digest
}

func assertCandidateAPISafe(t *testing.T, candidate map[string]any) {
	t.Helper()
	if len(candidate) != 4 {
		t.Fatalf("candidate leaked fields: %#v", candidate)
	}
	for _, key := range []string{"version", "digest", "staged_at", "files"} {
		if _, ok := candidate[key]; !ok {
			t.Fatalf("missing %s", key)
		}
	}
	b, _ := json.Marshal(candidate)
	for _, bad := range []string{"directory", "source", "feed-secret", "baseVersion", "baseDigest", "manifestSHA256"} {
		if strings.Contains(string(b), bad) {
			t.Fatalf("candidate leaked %s: %s", bad, b)
		}
	}
}

func candidateAPIApplyBody(digest string) string { return `{"digest":"` + digest + `"}` }

func TestCandidateAPIPinsStagedBytesAndLegacyApplyStillFetches(t *testing.T) {
	f := newCandidateAPITest(t, nil)
	status, body := f.request(t, "POST", "/api/subscribe/check", "{}", "", nil)
	candidateAPIObject(t, status, body, 200)
	st, err := f.up.Status()
	if err != nil || st.Candidate != nil || st.Version != "" || f.payloads.Load() != 0 {
		t.Fatalf("check staged/installed payload: %+v %v", st, err)
	}
	status, body = f.request(t, "GET", "/api/subscribe", "", "", nil)
	initial := candidateAPIObject(t, status, body, 200)
	if candidate, exists := initial["candidate"]; !exists || candidate != nil {
		t.Fatalf("missing candidate must be explicit null: %s", body)
	}
	digest := f.stage(t)
	status, body = f.request(t, "GET", "/api/subscribe", "", "", nil)
	obj := candidateAPIObject(t, status, body, 200)
	candidate, ok := obj["candidate"].(map[string]any)
	if !ok {
		t.Fatal(body)
	}
	assertCandidateAPISafe(t, candidate)
	if candidate["digest"] != digest {
		t.Fatal(body)
	}
	st, err = f.up.Status()
	if err != nil || st.Version != "" || len(st.History) != 0 {
		t.Fatalf("stage changed installed state: %+v %v", st, err)
	}
	f.feed.Store(candidateAPIFeed{version: "2026.12.20-2", body: "network B rules\n"})
	before := f.requests.Load()
	status, body = f.request(t, "POST", "/api/subscribe/apply-candidate", candidateAPIApplyBody(digest), "", nil)
	obj = candidateAPIObject(t, status, body, 200)
	if obj["version"] != "2026.12.20-1" || obj["installed"] != true || f.requests.Load() != before {
		t.Fatalf("not offline A apply: %s requests=%d/%d", body, before, f.requests.Load())
	}
	got, err := os.ReadFile(filepath.Join(f.root, "current", "rules.conf"))
	if err != nil || string(got) != "candidate A rules\n" {
		t.Fatalf("live=%q err=%v", got, err)
	}
	status, body = f.request(t, "POST", "/api/subscribe/apply", "{}", "", nil)
	obj = candidateAPIObject(t, status, body, 200)
	if obj["version"] != "2026.12.20-2" || f.requests.Load() <= before {
		t.Fatal("legacy apply stopped fetching: " + body)
	}
	got, err = os.ReadFile(filepath.Join(f.root, "current", "rules.conf"))
	if err != nil || string(got) != "network B rules\n" {
		t.Fatalf("legacy live=%q err=%v", got, err)
	}
}

func TestCandidateAPIConflictsNeverChangeInstalledState(t *testing.T) {
	f := newCandidateAPITest(t, nil)
	status, body := f.request(t, "POST", "/api/subscribe/apply-candidate", candidateAPIApplyBody(strings.Repeat("0", 64)), "", nil)
	candidateAPIObject(t, status, body, 409)
	digestA := f.stage(t)
	status, body = f.request(t, "POST", "/api/subscribe/apply-candidate", candidateAPIApplyBody(strings.Repeat("0", 64)), "", nil)
	candidateAPIObject(t, status, body, 409)
	st, err := f.up.Status()
	if err != nil || st.Version != "" {
		t.Fatalf("wrong digest installed %+v %v", st, err)
	}
	f.feed.Store(candidateAPIFeed{version: "2026.12.20-2", body: "new candidate B\n"})
	digestB := f.stage(t)
	if digestA == digestB {
		t.Fatal("new candidate reused digest")
	}
	status, body = f.request(t, "POST", "/api/subscribe/apply-candidate", candidateAPIApplyBody(digestA), "", nil)
	candidateAPIObject(t, status, body, 409)
	// A network apply advances the base without approving the old candidate.
	f.feed.Store(candidateAPIFeed{version: "2026.12.20-3", body: "installed C\n"})
	status, body = f.request(t, "POST", "/api/subscribe/apply", "{}", "", nil)
	candidateAPIObject(t, status, body, 200)
	status, body = f.request(t, "POST", "/api/subscribe/apply-candidate", candidateAPIApplyBody(digestB), "", nil)
	candidateAPIObject(t, status, body, 409)
	got, err := os.ReadFile(filepath.Join(f.root, "current", "rules.conf"))
	if err != nil || string(got) != "installed C\n" {
		t.Fatalf("stale candidate changed live=%q %v", got, err)
	}
}

func TestCandidateAPIBodyAuthenticationAndReadOnlyDenial(t *testing.T) {
	f := newCandidateAPITest(t, nil)
	good := candidateAPIApplyBody(strings.Repeat("a", 64))
	for _, body := range []string{"", "{}", "null", "[]", `{"digest":null}`, `{"digest":42}`, `{"digest":"abc"}`, `{"digest":"` + strings.Repeat("A", 64) + `"}`, `{"Digest":"` + strings.Repeat("a", 64) + `"}`, good + " {}", good[:len(good)-1] + `,"extra":true}`, good[:len(good)-1] + `,"digest":"` + strings.Repeat("b", 64) + `"}`} {
		status, response := f.request(t, "POST", "/api/subscribe/apply-candidate", body, "", nil)
		if status != 400 {
			t.Fatalf("body=%q status=%d response=%s", body, status, response)
		}
	}
	for _, path := range []string{"/api/subscribe/stage", "/api/subscribe/apply-candidate"} {
		status, body := f.request(t, "POST", path, good, "", map[string]string{"Authorization": "Basic aW52YWxpZDppbnZhbGlk"})
		if status != 401 {
			t.Fatalf("bad Basic %s=%d %s", path, status, body)
		}
		for _, method := range []string{"GET", "POST", "PUT", "HEAD", "OPTIONS", "DELETE"} {
			status, body := f.request(t, method, path, good, f.readOnly, nil)
			if status != 403 {
				t.Fatalf("readonly %s %s=%d %s", method, path, status, body)
			}
		}
		for _, headers := range []map[string]string{{"Origin": "https://cross-site.invalid"}, {"Sec-Fetch-Site": "cross-site"}} {
			status, body := f.request(t, "POST", path, good, "", headers)
			if status != 403 {
				t.Fatalf("CSRF %s=%d %s", path, status, body)
			}
		}
		status, body = f.request(t, "GET", path, "", "", nil)
		if status != 405 {
			t.Fatalf("GET %s=%d %s", path, status, body)
		}
		status, body = f.request(t, "POST", path, good, "", map[string]string{"Content-Type": "text/plain"})
		if status != 415 {
			t.Fatalf("non-JSON %s=%d %s", path, status, body)
		}
		status, body = f.request(t, "POST", path, strings.Repeat("x", MaxBodyBytes+1), "", nil)
		if status != 413 {
			t.Fatalf("oversized %s=%d %s", path, status, body)
		}
	}
	f.rt.cfg.Admin.ManagementAllowedCIDR = []string{"192.0.2.0/24"}
	for _, path := range []string{"/api/subscribe/stage", "/api/subscribe/apply-candidate"} {
		status, body := f.request(t, "POST", path, good, "", map[string]string{"X-Forwarded-For": "192.0.2.1"})
		if status != 403 {
			t.Fatalf("peer CIDR %s=%d %s", path, status, body)
		}
	}
	// All rejected requests must be rejected before touching the feed.
	if f.requests.Load() != 0 {
		t.Fatal("rejected request contacted feed")
	}
}

func TestCandidateAPIPostCommitFailureReportsInstalled(t *testing.T) {
	f := newCandidateAPITest(t, func(update.Result) error { return errors.New("reload failed secret-path") })
	digest := f.stage(t)
	status, body := f.request(t, "POST", "/api/subscribe/apply-candidate", candidateAPIApplyBody(digest), "", nil)
	obj := candidateAPIObject(t, status, body, 502)
	if obj["status"] != "applied_with_error" || obj["installed"] != true || obj["updated"] != true || obj["version"] != "2026.12.20-1" || strings.Contains(body, "secret-path") {
		t.Fatal(body)
	}
	st, err := f.up.Status()
	if err != nil || st.Version != "2026.12.20-1" {
		t.Fatalf("disk status=%+v %v", st, err)
	}
	got, err := os.ReadFile(filepath.Join(f.root, "current", "rules.conf"))
	if err != nil || string(got) != "candidate A rules\n" {
		t.Fatalf("committed live=%q %v", got, err)
	}
	// The legacy network action has the same truthful post-commit error split.
	f.feed.Store(candidateAPIFeed{version: "2026.12.20-2", body: "network B committed\n"})
	status, body = f.request(t, "POST", "/api/subscribe/apply", "{}", "", nil)
	obj = candidateAPIObject(t, status, body, 502)
	if obj["status"] != "applied_with_error" || obj["installed"] != true || obj["version"] != "2026.12.20-2" || strings.Contains(body, "secret-path") {
		t.Fatal(body)
	}
	st, err = f.up.Status()
	if err != nil || st.Version != "2026.12.20-2" {
		t.Fatalf("legacy committed status=%+v %v", st, err)
	}
}
