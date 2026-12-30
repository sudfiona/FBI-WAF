package admin

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"

	"fbiwaf/internal/config"
)

// These tests exercise the public handler rather than calling restricted handlers directly.
func blackboxIdentityFixture(t *testing.T) (*Server, *v1TestRuntime, string) {
	t.Helper()
	s, rt := newV1Test(t)
	t.Cleanup(s.Close)
	token := strings.Repeat("blackbox-a-token-", 3)
	rt.cfg.Tenants = []config.Tenant{{ID: "tenant-a", Name: "A"}, {ID: "tenant-b", Name: "B"}}
	rt.cfg.Sites[0].TenantID = "tenant-a"
	rt.cfg.Sites = append(rt.cfg.Sites, config.Site{ID: "second", Name: "Second", TenantID: "tenant-a", Domains: []string{"second.test"}, Upstream: "http://127.0.0.1:8081", Mode: config.ModeBlock})
	rt.cfg.Accounts = []config.ManagementAccount{
		{ID: "reader-a", Username: "reader-a", Role: "auditor", TenantIDs: []string{"tenant-a"}, TokenHash: identityTokenHash(token)},
		{ID: "reader-b", Username: "reader-b", Role: "analyst", TenantIDs: []string{"tenant-b"}, TokenHash: identityTokenHash(strings.Repeat("blackbox-b-token-", 3))},
	}
	return s, rt, token
}

func blackboxJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func blackboxRootRequest(s *Server, rt *v1TestRuntime, method, path string, body []byte) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(string(body)))
	r.RemoteAddr = "127.0.0.1:34567"
	r.SetBasicAuth(rt.Config().Admin.User, rt.Config().Admin.Password)
	if len(body) > 0 {
		r.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w
}

func TestIdentityBlackboxConfigExportMasksCredentialsWithoutChangingLive(t *testing.T) {
	s, rt, _ := blackboxIdentityFixture(t)
	hash, err := HashPassword("blackbox-password", 10)
	if err != nil {
		t.Fatal(err)
	}
	rt.cfg.Accounts[0].PasswordHash = hash
	before := string(blackboxJSON(t, rt.Config()))
	w := blackboxRootRequest(s, rt, "GET", "/api/config", nil)
	if w.Code != 200 {
		t.Fatalf("config export: status=%d body=%s", w.Code, w.Body)
	}
	var exported config.Config
	if err := json.Unmarshal(w.Body.Bytes(), &exported); err != nil {
		t.Fatal(err)
	}
	if len(exported.Accounts) != 2 {
		t.Fatalf("missing exported accounts: %s", w.Body)
	}
	for _, a := range exported.Accounts {
		if a.PasswordHash != RedactedPassword || a.TokenHash != RedactedPassword {
			t.Fatalf("unmasked account: %+v", a)
		}
	}
	for _, secret := range []string{hash, rt.cfg.Accounts[0].TokenHash, rt.cfg.Accounts[1].TokenHash, rt.cfg.Admin.Password, rt.cfg.Admin.APIToken} {
		if strings.Contains(w.Body.String(), secret) {
			t.Fatal("config export disclosed a credential")
		}
	}
	w = requestV1(s, "GET", "/api/v1/accounts", "", rt.cfg.Admin.APIToken, nil)
	assertEnvelope(t, w, 200)
	if strings.Contains(w.Body.String(), "hash") || strings.Contains(w.Body.String(), hash) {
		t.Fatalf("account inventory disclosed hashes: %s", w.Body)
	}
	if after := string(blackboxJSON(t, rt.Config())); after != before {
		t.Fatal("export modified the live configuration")
	}
}

func TestIdentityBlackboxRestoreRoundtripAndProtectedSections(t *testing.T) {
	s, rt, _ := blackboxIdentityFixture(t)
	before := string(blackboxJSON(t, rt.Config()))
	for _, body := range [][]byte{[]byte(`{"mode":"monitor"}`), blackboxJSON(t, redactConfig(rt.Config())), blackboxJSON(t, rt.Config())} {
		restored, err := s.restoreConfigSecrets(body)
		if err != nil {
			t.Fatal(err)
		}
		var got config.Config
		if err := json.Unmarshal(restored, &got); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got.Accounts, rt.cfg.Accounts) || !reflect.DeepEqual(got.Tenants, rt.cfg.Tenants) {
			t.Fatalf("identity lost on restore: %s", restored)
		}
		if string(blackboxJSON(t, rt.Config())) != before {
			t.Fatal("restore mutated live configuration")
		}
	}
	changes := []struct {
		name string
		edit func(map[string]any)
	}{
		{"account scope", func(d map[string]any) { d["accounts"].([]any)[0].(map[string]any)["tenant_ids"] = []any{"tenant-b"} }},
		{"account reorder", func(d map[string]any) { a := d["accounts"].([]any); a[0], a[1] = a[1], a[0] }},
		{"account remove", func(d map[string]any) { d["accounts"] = d["accounts"].([]any)[:1] }},
		{"all accounts remove", func(d map[string]any) { d["accounts"] = []any{} }},
		{"null accounts", func(d map[string]any) { d["accounts"] = nil }},
		{"fake token hash", func(d map[string]any) {
			d["accounts"].([]any)[0].(map[string]any)["token_hash"] = strings.Repeat("0", 64)
		}},
		{"fake password hash", func(d map[string]any) {
			d["accounts"].([]any)[0].(map[string]any)["password_hash"] = "not-a-bcrypt-hash"
		}},
		{"tenant name", func(d map[string]any) { d["tenants"].([]any)[0].(map[string]any)["name"] = "replacement" }},
		{"tenant reorder", func(d map[string]any) { a := d["tenants"].([]any); a[0], a[1] = a[1], a[0] }},
		{"tenant remove", func(d map[string]any) { d["tenants"] = []any{} }},
	}
	// Persist the exact live baseline so rejected HTTP saves must preserve disk too.
	if err := config.Save(rt.Config(), s.path); err != nil {
		t.Fatal(err)
	}
	diskBefore, err := os.ReadFile(s.path)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range changes {
		t.Run(tc.name, func(t *testing.T) {
			var doc map[string]any
			if err := json.Unmarshal(blackboxJSON(t, redactConfig(rt.Config())), &doc); err != nil {
				t.Fatal(err)
			}
			tc.edit(doc)
			body := blackboxJSON(t, doc)
			if _, err := s.restoreConfigSecrets(body); err == nil {
				t.Fatal("protected identity mutation accepted")
			}
			w := blackboxRootRequest(s, rt, "PUT", "/api/config", body)
			if w.Code != 400 {
				t.Fatalf("protected save: status=%d body=%s", w.Code, w.Body)
			}
			if string(blackboxJSON(t, rt.Config())) != before {
				t.Fatal("rejected save changed live configuration")
			}
			diskAfter, err := os.ReadFile(s.path)
			if err != nil || string(diskAfter) != string(diskBefore) {
				t.Fatalf("rejected save changed disk: %v", err)
			}
		})
	}
}

func TestIdentityBlackboxLegacyPUTPreservesTenantOwnership(t *testing.T) {
	s, rt, _ := blackboxIdentityFixture(t)
	w := blackboxRootRequest(s, rt, "PUT", "/api/sites/demo", []byte(`{"name":"Renamed","domains":["example.test"],"upstream":"http://127.0.0.1:8080","mode":"block"}`))
	if w.Code != 200 {
		t.Fatalf("legacy PUT: status=%d body=%s", w.Code, w.Body)
	}
	if rt.Config().Sites[0].TenantID != "tenant-a" {
		t.Fatal("legacy PUT silently reassigned site ownership")
	}
	disk, err := config.Load(s.path)
	if err != nil || disk.Sites[0].TenantID != "tenant-a" {
		t.Fatalf("persisted tenant changed: %v", err)
	}
}

func TestIdentityBlackboxScopeShrinkAndDeletionApplyOnNextRequest(t *testing.T) {
	s, rt, token := blackboxIdentityFixture(t)
	assertEnvelope(t, requestV1(s, "GET", "/api/v1/sites/second", "", token, nil), 200)
	next := *rt.Config()
	next.Accounts = append([]config.ManagementAccount(nil), next.Accounts...)
	next.Accounts[0].TenantIDs = nil
	next.Accounts[0].SiteIDs = []string{"demo"}
	rt.Reload(&next)
	assertEnvelope(t, requestV1(s, "GET", "/api/v1/sites/second", "", token, nil), 404)
	assertEnvelope(t, requestV1(s, "GET", "/api/v1/sites/demo", "", token, nil), 200)
	next = *rt.Config()
	next.Accounts = append([]config.ManagementAccount(nil), next.Accounts[1:]...)
	rt.Reload(&next)
	assertEnvelope(t, requestV1(s, "GET", "/api/v1/sites/demo", "", token, nil), 401)
	// Removing the final account must not let its credential become root authority.
	next = *rt.Config()
	next.Accounts = nil
	rt.Reload(&next)
	for _, path := range []string{"/api/v1/sites", "/api/config"} {
		w := requestV1(s, "GET", path, "", token, nil)
		if w.Code != 401 {
			t.Fatalf("deleted credential fallback: path=%s status=%d body=%s", path, w.Code, w.Body)
		}
	}
	assertEnvelope(t, requestV1(s, "GET", "/api/v1/sites", "", rt.Config().Admin.APIToken, nil), 200)
}
