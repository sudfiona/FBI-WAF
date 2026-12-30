package admin

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"

	"fbiwaf/internal/config"
)

func TestV1HotlinkStrictValidationDoesNotPublish(t *testing.T) {
	s, rt, c := newTamperAPITest(t)
	t.Cleanup(s.Close)
	before, _ := json.Marshal(rt.Config())
	for _, method := range []string{"POST", "PUT"} {
		for _, raw := range []string{
			`{"enabled":true}`,
			`{"enabled":true,"path_globs":["/static/*"]}`,
			`{"enabled":false,"path_globs":["/bad["]}`,
			`{"enabled":false,"allowed_origins":["https://trusted.example@evil.test"]}`,
			`{"enabled":true,"path_globs":["/static/*"],"allowed_origins":["https://example.com/path"]}`,
			`{"allowed_origins":["https://example.com","https://EXAMPLE.com:443/"]}`,
			`{"allowed_origins":["https://example.com:"]}`,
			`{"allow_empty_referer":"true"}`,
			`{"unexpected":true}`,
		} {
			path := "/api/v1/sites/stable-id"
			if method == "POST" {
				path = "/api/v1/sites"
			}
			body := `{"id":"stable-id","domains":["demo.test"],"upstream":"http://127.0.0.1:1","hotlink":` + raw + `}`
			assertEnvelope(t, requestV1(s, method, path, body, c.Admin.APIToken, nil), 400)
			after, _ := json.Marshal(rt.Config())
			if string(after) != string(before) {
				t.Fatalf("rejected %s published runtime state: %s", method, raw)
			}
		}
	}
}

func TestV1HotlinkCreateUpdateGetAndReload(t *testing.T) {
	s, rt, c := newTamperAPITest(t)
	t.Cleanup(s.Close)
	h := config.Hotlink{Enabled: true, PathGlobs: []string{"/static/*"}, AllowedOrigins: []string{"HTTPS://Example.COM:443/", "http://[2001:db8::1]:8080"}, AllowEmptyReferer: true}
	for _, method := range []string{"POST", "PUT"} {
		path := "/api/v1/sites/hotlink-site"
		if method == "POST" {
			path = "/api/v1/sites"
		} else {
			h.AllowEmptyReferer = false
		}
		body, _ := json.Marshal(map[string]any{"id": "hotlink-site", "domains": []string{"hotlink.test"}, "upstream": "http://127.0.0.1:1", "hotlink": h})
		assertEnvelope(t, requestV1(s, method, path, string(body), c.Admin.APIToken, nil), 200)
		for _, collection := range []bool{false, true} {
			getPath := "/api/v1/sites/hotlink-site"
			if collection {
				getPath = "/api/v1/sites"
			}
			w := requestV1(s, "GET", getPath, "", c.Admin.APIToken, nil)
			assertEnvelope(t, w, 200)
			var envelope struct {
				Data json.RawMessage `json:"data"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &envelope); err != nil {
				t.Fatal(err)
			}
			var got config.Site
			if collection {
				var rows struct {
					Sites []config.Site `json:"sites"`
				}
				if err := json.Unmarshal(envelope.Data, &rows); err != nil {
					t.Fatal(err)
				}
				for _, row := range rows.Sites {
					if row.ID == "hotlink-site" {
						got = row
					}
				}
			} else if err := json.Unmarshal(envelope.Data, &got); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got.Hotlink, h) {
				t.Fatalf("GET lost or rewrote hotlink: %+v", got.Hotlink)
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
		index := siteIndex(rt.Config(), "hotlink-site")
		if index < 0 || !reflect.DeepEqual(rt.Config().Sites[index].Hotlink, h) {
			t.Fatal("disk decode/reload lost hotlink")
		}
	}
}
