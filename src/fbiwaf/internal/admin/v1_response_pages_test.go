package admin

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"

	"fbiwaf/internal/config"
	"fbiwaf/internal/responsepage"
)

func TestV1ResponsePagesCreateUpdateGetAndReload(t *testing.T) {
	s, rt, c := newTamperAPITest(t)
	t.Cleanup(s.Close)
	c.ResponsePages = responsepage.Config{BrandName: "Global brand", BlockTitle: "Global blocked"}
	rt.Reload(c)
	custom := responsepage.Config{BrandName: `站点 "FBI" <&>`, AccentColor: "#123abc", SupportURL: "https://support.example/help?x=1&y=2", SupportText: "帮助 <&>", FooterText: "中文页脚", BlockTitle: "拦截", BlockMessage: "拦截提示", ErrorTitle: "错误", ErrorMessage: "错误提示", ChallengeTitle: "人机验证", ChallengeMessage: "验证提示", BlockHTML: `<main>{{brand_name}}</main>`, ErrorHTML: `<main>{{brand_name}}</main>`, ChallengeHTML: `<main>{{brand_name}}{{challenge}}</main>`}
	for i, pages := range []*responsepage.Config{&custom, {}, &custom, nil, &custom} {
		method, path := "PUT", "/api/v1/sites/page-site"
		if i == 0 {
			method, path = "POST", "/api/v1/sites"
		}
		body, _ := json.Marshal(map[string]any{"id": "page-site", "domains": []string{"pages.test"}, "upstream": "http://127.0.0.1:1", "response_pages": pages})
		assertEnvelope(t, requestV1(s, method, path, string(body), c.Admin.APIToken, nil), 200)
		for _, getPath := range []string{"/api/v1/sites/page-site", "/api/v1/sites"} {
			w := requestV1(s, "GET", getPath, "", c.Admin.APIToken, nil)
			assertEnvelope(t, w, 200)
			var envelope struct {
				Data json.RawMessage `json:"data"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &envelope); err != nil {
				t.Fatal(err)
			}
			var row map[string]json.RawMessage
			if getPath == "/api/v1/sites" {
				var collection struct {
					Sites []map[string]json.RawMessage `json:"sites"`
				}
				if err := json.Unmarshal(envelope.Data, &collection); err != nil {
					t.Fatal(err)
				}
				for _, item := range collection.Sites {
					if string(item["id"]) == `"page-site"` {
						row = item
					}
				}
			} else if err := json.Unmarshal(envelope.Data, &row); err != nil {
				t.Fatal(err)
			}
			if row == nil {
				t.Fatal("site absent from GET")
			}
			value, exists := row["response_pages"]
			if exists != (pages != nil) {
				t.Fatalf("GET override presence=%v, want %v", exists, pages != nil)
			}
			var got *responsepage.Config
			if exists {
				if err := json.Unmarshal(value, &got); err != nil {
					t.Fatal(err)
				}
			}
			if !reflect.DeepEqual(got, pages) {
				t.Fatalf("GET changed response pages: %+v want %+v", got, pages)
			}
			if pages != nil && *pages == (responsepage.Config{}) && string(value) != "{}" {
				t.Fatalf("GET lost explicit {}: %s", value)
			}
		}
		file, err := os.ReadFile(s.path)
		if err != nil {
			t.Fatal(err)
		}
		loaded, err := config.Decode(file)
		if err != nil {
			t.Fatal(err)
		}
		if err := rt.ReloadChecked(loaded); err != nil {
			t.Fatal(err)
		}
		index := siteIndex(rt.Config(), "page-site")
		if index < 0 || !reflect.DeepEqual(rt.Config().Sites[index].ResponsePages, pages) || rt.Config().ResponsePages != c.ResponsePages {
			t.Fatal("disk decode/reload changed override/global")
		}
	}
	// Omission in a full site replacement also clears an earlier override.
	body := `{"domains":["pages.test"],"upstream":"http://127.0.0.1:1"}`
	assertEnvelope(t, requestV1(s, "PUT", "/api/v1/sites/page-site", body, c.Admin.APIToken, nil), 200)
	if rt.Config().Sites[siteIndex(rt.Config(), "page-site")].ResponsePages != nil {
		t.Fatal("omission did not inherit global")
	}
}

func TestV1ResponsePagesRejectWithoutDiskOrRuntimeMutation(t *testing.T) {
	s, rt, c := newTamperAPITest(t)
	t.Cleanup(s.Close)
	if err := config.Save(c, s.path); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(s.path)
	runtimeBefore, _ := json.Marshal(rt.Config())
	for _, method := range []string{"POST", "PUT"} {
		for _, raw := range []string{
			`{"accent_color":"red; color:blue"}`, `{"support_url":"javascript:alert(1)"}`,
			`{"block_html":"{{"}`, `{"error_html":"{{"}`, `{"challenge_html":"{{"}`,
			`{"challenge_html":"<main>No widget</main>"}`, `{"challenge_html":"{{challenge}}{{challenge}}"}`,
			`{"block_html":"` + strings.Repeat("x", (64<<10)+1) + `"}`,
			`{"unexpected":true}`, `{"brand_name":true}`, `[]`, `"file:///etc/passwd"`,
		} {
			path := "/api/v1/sites/stable-id"
			if method == "POST" {
				path = "/api/v1/sites"
			}
			body := `{"id":"stable-id","domains":["demo.test"],"upstream":"http://127.0.0.1:1","response_pages":` + raw + `}`
			w := requestV1(s, method, path, body, c.Admin.APIToken, nil)
			assertEnvelope(t, w, 400)
			if !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
				t.Fatal("API error changed to HTML")
			}
			after, err := os.ReadFile(s.path)
			runtimeAfter, _ := json.Marshal(rt.Config())
			if err != nil || !bytes.Equal(before, after) || !bytes.Equal(runtimeBefore, runtimeAfter) {
				t.Fatalf("rejected pages changed disk/runtime: %v", err)
			}
		}
	}
}

func TestV1ResponsePagesMaximumTemplatesFitManagementBodyLimit(t *testing.T) {
	s, _, c := newTamperAPITest(t)
	t.Cleanup(s.Close)
	// HTML punctuation expands under JSON escaping; exercise three full templates.
	html := strings.Repeat("<p>&</p>", (64<<10)/8)
	pages := responsepage.Config{BlockHTML: html, ErrorHTML: html, ChallengeHTML: html[:len(html)-16] + "{{challenge}}xxx"}
	body, _ := json.Marshal(map[string]any{"domains": []string{"demo.test"}, "upstream": "http://127.0.0.1:1", "response_pages": pages})
	if len(body) >= MaxBodyBytes {
		t.Fatalf("bounded templates exceed management body limit: %d", len(body))
	}
	assertEnvelope(t, requestV1(s, "PUT", "/api/v1/sites/stable-id", string(body), c.Admin.APIToken, nil), 200)
}

func TestGlobalResponsePagesConfigAPIPersistsAndRejectsInvalid(t *testing.T) {
	s, rt, c := newTamperAPITest(t)
	t.Cleanup(s.Close)
	c.Admin.Password = "page-config-api-testing-2026"
	c.Admin.Secret = "page-config-api-secret-testing-2026"
	rt.Reload(c)
	request := func(method, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/api/config", strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:32100"
		r.SetBasicAuth(c.Admin.User, c.Admin.Password)
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}
	c.ResponsePages = responsepage.Config{BrandName: "全局品牌 <&>", ErrorHTML: "<main>{{brand_name}}: {{message}}</main>"}
	body, _ := json.Marshal(c)
	if w := request("PUT", string(body)); w.Code != 200 {
		t.Fatalf("global save failed: %d %s", w.Code, w.Body.String())
	}
	w := request("GET", "")
	var got config.Config
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.ResponsePages != c.ResponsePages {
		t.Fatalf("GET lost global pages: %d %s", w.Code, w.Body.String())
	}
	before, err := os.ReadFile(s.path)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := config.Decode(before)
	if err != nil {
		t.Fatal(err)
	}
	if err := rt.ReloadChecked(loaded); err != nil {
		t.Fatal(err)
	}
	if rt.Config().ResponsePages != c.ResponsePages {
		t.Fatal("global pages lost during disk reload")
	}
	runtimeBefore, _ := json.Marshal(rt.Config())
	next := *loaded
	next.ResponsePages.SupportURL = "file:///etc/passwd"
	body, _ = json.Marshal(next)
	if w := request("PUT", string(body)); w.Code != 400 {
		t.Fatalf("invalid global pages accepted: %d %s", w.Code, w.Body.String())
	}
	after, err := os.ReadFile(s.path)
	runtimeAfter, _ := json.Marshal(rt.Config())
	if err != nil || !bytes.Equal(before, after) || !bytes.Equal(runtimeBefore, runtimeAfter) {
		t.Fatalf("invalid global update changed config: %v", err)
	}
}

func TestV1GlobalResponsePagesIsolatedUpdateWithLargeConfig(t *testing.T) {
	s, rt, c := newTamperAPITest(t)
	t.Cleanup(s.Close)
	html := strings.Repeat("<p>&</p>", (64<<10)/8)
	for i := range c.Sites {
		c.Sites[i].ResponsePages = &responsepage.Config{BlockHTML: html, ErrorHTML: html, ChallengeHTML: html[:len(html)-16] + "{{challenge}}xxx"}
	}
	c.ResponsePages = responsepage.Config{BrandName: "Original global"}
	initial, _ := json.Marshal(c)
	var err error
	c, err = config.Decode(initial)
	if err != nil {
		t.Fatal(err)
	}
	if err := rt.ReloadChecked(c); err != nil {
		t.Fatal(err)
	}
	original, _ := json.Marshal(rt.Config())
	if len(original) <= MaxBodyBytes {
		t.Fatalf("scale fixture too small: %d", len(original))
	}
	for _, pages := range []responsepage.Config{{BrandName: `全局 "新品牌" <&>`, SupportURL: "https://support.example/?a=1&b=2", BlockHTML: "<main>{{brand_name}}</main>"}, {}} {
		body, _ := json.Marshal(pages)
		w := requestV1(s, "PUT", "/api/v1/response-pages", string(body), c.Admin.APIToken, nil)
		assertEnvelope(t, w, 200)
		var envelope struct {
			Data responsepage.Config `json:"data"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &envelope); err != nil || envelope.Data != pages {
			t.Fatalf("PUT returned wrong theme: %s, %v", w.Body.String(), err)
		}
		w = requestV1(s, "GET", "/api/v1/response-pages", "", c.Admin.APIToken, nil)
		assertEnvelope(t, w, 200)
		if err := json.Unmarshal(w.Body.Bytes(), &envelope); err != nil || envelope.Data != pages {
			t.Fatalf("GET returned wrong theme: %s, %v", w.Body.String(), err)
		}
		if len(w.Body.Bytes()) >= MaxBodyBytes || bytes.Contains(w.Body.Bytes(), []byte(`"sites"`)) {
			t.Fatal("dedicated GET returned full configuration")
		}
		file, err := os.ReadFile(s.path)
		if err != nil {
			t.Fatal(err)
		}
		loaded, err := config.Decode(file)
		if err != nil {
			t.Fatal(err)
		}
		if err := rt.ReloadChecked(loaded); err != nil {
			t.Fatal(err)
		}
		if loaded.ResponsePages != pages {
			t.Fatal("global theme lost after disk decode/reload")
		}
		// Compare every other field, including credentials, policies and site overrides.
		loaded.ResponsePages = c.ResponsePages
		preserved, _ := json.Marshal(loaded)
		if !bytes.Equal(preserved, original) {
			t.Fatal("theme update changed unrelated configuration")
		}
		loaded.ResponsePages = pages
	}
}

func TestV1GlobalResponsePagesValidationAuthAndBodyLimit(t *testing.T) {
	s, rt := newV1Test(t)
	t.Cleanup(s.Close)
	path, token := "/api/v1/response-pages", rt.Config().Admin.APIToken
	before, _ := os.ReadFile(s.path)
	runtimeBefore, _ := json.Marshal(rt.Config())
	for _, tc := range []struct {
		body   string
		status int
	}{
		{`{"support_url":"file:///etc/passwd"}`, 400}, {`{"accent_color":"red"}`, 400},
		{`{"challenge_html":"<p>no widget</p>"}`, 400}, {`{"brand_name":true}`, 400},
		{`{"unexpected":true}`, 400}, {`null`, 400}, {`[]`, 400}, {`{} {}`, 400},
		{`{"block_html":"` + strings.Repeat("x", (64<<10)+1) + `"}`, 400},
		{`{"block_html":"` + strings.Repeat("x", MaxBodyBytes) + `"}`, 413},
	} {
		t.Run(fmt.Sprintf("%d-%d", tc.status, len(tc.body)), func(t *testing.T) { assertEnvelope(t, requestV1(s, "PUT", path, tc.body, token, nil), tc.status) })
	}
	assertEnvelope(t, requestV1(s, "GET", path, "", "", nil), 401)
	assertEnvelope(t, requestV1(s, "PUT", path, `{}`, "", nil), 401)
	assertEnvelope(t, requestV1(s, "POST", path, `{}`, token, nil), 405)
	r := httptest.NewRequest("PUT", path, strings.NewReader(`{}`))
	r.RemoteAddr = "127.0.0.1:32100"
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "https://other.example")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	assertEnvelope(t, w, 403)
	r.Header.Del("Origin")
	r.Header.Set("Content-Type", "text/plain")
	w = httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	assertEnvelope(t, w, 415)
	after, _ := os.ReadFile(s.path)
	runtimeAfter, _ := json.Marshal(rt.Config())
	if !bytes.Equal(before, after) || !bytes.Equal(runtimeBefore, runtimeAfter) {
		t.Fatal("rejected theme request changed disk/runtime")
	}
}
