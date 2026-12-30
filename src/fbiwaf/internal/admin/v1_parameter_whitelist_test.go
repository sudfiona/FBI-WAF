package admin

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"fbiwaf/internal/config"
	"fbiwaf/internal/fusion"
)

func TestV1ParameterWhitelistCRUDPersistenceAndIsolation(t *testing.T) {
	s, rt := newV1Test(t)
	token := rt.Config().Admin.APIToken
	assertEnvelope(t, requestV1(s, "POST", "/api/v1/sites", `{"id":"other","domain":"other.test","upstream":"http://127.0.0.1:8081"}`, token, nil), 200)
	const route = "/api/v1/sites/demo/whitelist"
	const entry = `{"type":"parameter","entry":{"path":"/search","method":"GET","parameters":{"q":"safe","page":"1"}}}`
	for i := 0; i < 2; i++ {
		assertEnvelope(t, requestV1(s, "POST", route, entry, token, nil), 200)
	}
	w := requestV1(s, "GET", route, "", token, nil)
	assertEnvelope(t, w, 200)
	var list struct {
		Data struct {
			Parameters []fusion.ParameterWhitelistEntry `json:"parameters"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Data.Parameters) != 1 || list.Data.Parameters[0].Parameters["q"] != "safe" {
		t.Fatalf("bad list: %s", w.Body.String())
	}
	disk, err := config.Load(s.path)
	if err != nil {
		t.Fatal(err)
	}
	if len(disk.Sites[0].Fusion.ParameterWhitelist) != 1 || len(rt.center.Policy("other").ParameterWhitelist) != 0 {
		t.Fatal("policy not persisted or crossed sites")
	}
	ctx := fusion.HTTPContext{SiteID: "demo", Method: "GET", URI: "/search?page=1&q=safe", RawPath: "/search"}
	evidence := []fusion.Result{{Source: fusion.ModuleSemanticEngine, Verdict: fusion.Block, RiskLevel: fusion.RiskCritical, Confidence: 1, Evidences: []fusion.Evidence{{AttackType: "sqli", Confidence: 1}}}}
	if got := rt.center.Detect(context.Background(), ctx, evidence); got.BlockReason != "whitelist matched" {
		t.Fatal(got)
	}
	ctx.SiteID = "other"
	if got := rt.center.Detect(context.Background(), ctx, evidence); got.Verdict != fusion.Block {
		t.Fatalf("cross site: %+v", got)
	}
	assertEnvelope(t, requestV1(s, "DELETE", route, entry, token, nil), 200)
	assertEnvelope(t, requestV1(s, "DELETE", route, entry, token, nil), 404)
	disk, err = config.Load(s.path)
	if err != nil {
		t.Fatal(err)
	}
	if len(disk.Sites[0].Fusion.ParameterWhitelist) != 0 || len(rt.center.Policy("demo").ParameterWhitelist) != 0 {
		t.Fatal("delete did not persist")
	}
	// Complete policy PUT uses the strict Policy decoder, including nested entries.
	assertEnvelope(t, requestV1(s, "PUT", "/api/v1/sites/demo/policy", `{"parameter_whitelist":[{"path":"/ping","method":"HEAD","parameters":{"ok":"1"}}]}`, token, nil), 200)
	disk, err = config.Load(s.path)
	if err != nil {
		t.Fatal(err)
	}
	if got := disk.Sites[0].Fusion.ParameterWhitelist; len(got) != 1 || got[0].Method != "HEAD" {
		t.Fatal("policy PUT dropped parameter whitelist")
	}
	for _, legacy := range []string{`{"type":"ip","value":"192.0.2.10"}`, `{"type":"path","value":"/health"}`} {
		assertEnvelope(t, requestV1(s, "POST", route, legacy, token, nil), 200)
		assertEnvelope(t, requestV1(s, "DELETE", route, legacy, token, nil), 200)
	}
}

func TestV1ParameterWhitelistRejectsInvalidAndConflictingFields(t *testing.T) {
	s, rt := newV1Test(t)
	token := rt.Config().Admin.APIToken
	for _, body := range []string{
		`{"type":"parameter","value":"safe"}`,
		`{"type":"parameter","entry":null}`,
		`{"type":"parameter","value":null,"entry":{"path":"/search","method":"GET","parameters":{"q":"safe"}}}`,
		`{"type":"parameter","entry":{"path":"/search","method":"POST","parameters":{"q":"safe"}}}`,
		`{"type":"parameter","entry":{"path":"/search","method":"GET","parameters":{}}}`,
		`{"type":"parameter","entry":{"path":"/search","method":"GET","parameters":{"q":"safe"},"prefix":true}}`,
		`{"type":"parameter","entry":{"path":"/search","method":"GET","parameters":{"q":"safe\n"}}}`,
		`{"type":"path","value":"/health","entry":null}`,
		`{"type":"ip","value":null}`,
	} {
		assertEnvelope(t, requestV1(s, "POST", "/api/v1/sites/demo/whitelist", body, token, nil), 400)
	}
	assertEnvelope(t, requestV1(s, "PUT", "/api/v1/sites/demo/policy", `{"parameter_whitelist":[{"path":"/search","method":"GET","parameters":{"q":"safe"},"unknown":true}]}`, token, nil), 400)
	if len(rt.center.Policy("demo").ParameterWhitelist) != 0 {
		t.Fatal("rejected mutation changed policy")
	}
}

func TestV1ParameterWhitelistCapacityAndSaveFailureAreAtomic(t *testing.T) {
	s, rt := newV1Test(t)
	token := rt.Config().Admin.APIToken
	const route = "/api/v1/sites/demo/whitelist"
	p := fusion.DefaultPolicy()
	for i := 0; i < 1000; i++ {
		p.ParameterWhitelist = append(p.ParameterWhitelist, fusion.ParameterWhitelistEntry{Path: "/search", Method: "GET", Parameters: map[string]string{"q": fmt.Sprint(i)}})
	}
	raw, err := json.Marshal(map[string]any{"parameter_whitelist": p.ParameterWhitelist})
	if err != nil {
		t.Fatal(err)
	}
	assertEnvelope(t, requestV1(s, "PUT", "/api/v1/sites/demo/policy", string(raw), token, nil), 200)
	const existing = `{"type":"parameter","entry":{"path":"/search","method":"GET","parameters":{"q":"0"}}}`
	const extra = `{"type":"parameter","entry":{"path":"/search","method":"GET","parameters":{"q":"extra"}}}`
	assertEnvelope(t, requestV1(s, "POST", route, existing, token, nil), 200)
	assertEnvelope(t, requestV1(s, "POST", route, extra, token, nil), 400)
	if len(rt.Config().Sites[0].Fusion.ParameterWhitelist) != 1000 {
		t.Fatal("capacity failure changed policy")
	}
	assertEnvelope(t, requestV1(s, "DELETE", route, existing, token, nil), 200)
	s.path = t.TempDir() // Atomic config replacement must fail, not publish runtime.
	w := requestV1(s, "POST", route, extra, token, nil)
	if w.Code < 400 {
		t.Fatalf("save failure reported success: %s", w.Body.String())
	}
	if len(rt.Config().Sites[0].Fusion.ParameterWhitelist) != 999 || len(rt.center.Policy("demo").ParameterWhitelist) != 999 {
		t.Fatal("failed save published whitelist")
	}
}
