package admin

import (
	"encoding/json"
	"reflect"
	"testing"

	"fbiwaf/internal/site"
)

func TestV1TamperScopeValidationAndSnapshot(t *testing.T) {
	s, rt, c := newTamperAPITest(t)
	t.Cleanup(s.Close)
	initial, _ := rt.TamperBaselineSnapshot("stable-id", 100)
	if initial.PathGlobs == nil || len(initial.PathGlobs) != 0 || initial.ScopeMode != "eligible_text_responses" {
		t.Fatalf("empty scope contract: %+v", initial)
	}
	for _, method := range []string{"POST", "PUT"} {
		for _, pattern := range []string{"relative", "/bad[", "/**", "/a/../b", "/a\\b"} {
			body, _ := json.Marshal(map[string]any{"id": "stable-id", "domains": []string{"demo.test"}, "upstream": "http://127.0.0.1:1", "tamper_glob": []string{pattern}})
			path := "/api/v1/sites/stable-id"
			if method == "POST" {
				path = "/api/v1/sites"
			}
			assertEnvelope(t, requestV1(s, method, path, string(body), c.Admin.APIToken, nil), 400)
		}
	}
	// A valid update persists the scope through the actual runtime reload path.
	patterns := []string{"/static/*", "/中文/?.html"}
	body, _ := json.Marshal(map[string]any{"id": "stable-id", "domains": []string{"demo.test"}, "upstream": "http://127.0.0.1:1", "tamper": true, "tamper_glob": patterns})
	assertEnvelope(t, requestV1(s, "PUT", "/api/v1/sites/stable-id", string(body), c.Admin.APIToken, nil), 200)
	w := requestV1(s, "GET", "/api/v1/sites/stable-id/tamper/baselines", "", c.Admin.APIToken, nil)
	assertEnvelope(t, w, 200)
	var envelope struct {
		Data site.TamperBaselineStatus `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.Data.ScopeMode != "url_path_globs" || !reflect.DeepEqual(envelope.Data.PathGlobs, patterns) {
		t.Fatalf("scope metadata missing: %+v", envelope.Data)
	}
	status, ok := rt.TamperBaselineSnapshot("stable-id", 100)
	if !ok {
		t.Fatal("site missing")
	}
	status.PathGlobs[0] = "/mutated"
	after, _ := rt.TamperBaselineSnapshot("stable-id", 100)
	if !reflect.DeepEqual(after.PathGlobs, patterns) {
		t.Fatal("snapshot aliases active scope")
	}
}
