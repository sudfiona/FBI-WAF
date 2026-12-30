package admin

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"fbiwaf/internal/fusion"
)

func TestV1SampleMediaTypeHTTPRecovery(t *testing.T) {
	for _, tc := range []struct {
		name, body, want string
		headers          map[string]string
	}{
		{"json-parameter", `{"q":"normal","password":"private-canary"}`, `{"password":"[redacted]","q":"normal"}`, map[string]string{"Content-Type": `application/json; note="application/x-www-form-urlencoded"`}},
		{"form-parameter", "q=normal&password=private-canary", "password=%5Bredacted%5D&q=normal", map[string]string{"Content-Type": `application/x-www-form-urlencoded; note="application/json"`}},
		{"conflict", `{"q":"normal","password":"private-canary"}`, "", map[string]string{"Content-Type": "application/json", "content-type": "text/plain"}},
		{"invalid", `{"q":"normal","password":"private-canary"}`, "", map[string]string{"Content-Type": "application/json; =broken"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, rt := newV1Test(t)
			rt.center.Close()
			dir := t.TempDir()
			// A fixed clock exercises equal-timestamp ordering: the recovered
			// sample list may legitimately use ID order instead of live order.
			options := fusion.Options{FeedbackDir: dir, Now: func() time.Time { return time.Unix(1800000000, 0) }}
			rt.center = fusion.NewCenter(options)
			t.Cleanup(func() { rt.center.Close() })
			server := httptest.NewServer(s.Handler())
			defer server.Close()
			client := server.Client()
			call := func(method, path string, payload any, auth bool, status int) json.RawMessage {
				t.Helper()
				var body []byte
				var err error
				if payload != nil {
					body, err = json.Marshal(payload)
					if err != nil {
						t.Fatal(err)
					}
				}
				req, err := http.NewRequest(method, server.URL+path, bytes.NewReader(body))
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Content-Type", "application/json")
				if auth {
					req.Header.Set("Authorization", "Bearer "+rt.cfg.Admin.APIToken)
				}
				resp, err := client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				raw, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if err != nil || resp.StatusCode != status {
					t.Fatalf("%s %s status %d: %s (%v)", method, path, resp.StatusCode, raw, err)
				}
				if bytes.Contains(raw, []byte("private-canary")) {
					t.Fatal("private value returned")
				}
				var envelope struct {
					Data json.RawMessage `json:"data"`
				}
				if err := json.Unmarshal(raw, &envelope); err != nil {
					t.Fatal(err)
				}
				return envelope.Data
			}
			payload := map[string]any{"context": fusion.HTTPContext{SiteID: "demo", TraceID: "media", URI: "/media?q=query", Headers: tc.headers, RawBody: []byte(tc.body)}, "attack_type": "SQLI", "origin": "synthetic"}
			call("POST", "/api/v1/samples", payload, false, 401)
			if len(rt.center.Samples()) != 0 {
				t.Fatal("unauthenticated request created sample")
			}
			call("POST", "/api/v1/samples", payload, true, 200)
			if samples := rt.center.Samples(); len(samples) != 1 || string(samples[0].Context.RawBody) != tc.want {
				t.Fatalf("unexpected retained body: %+v", samples)
			}
			// Export requires at least two distinct samples. Keep this control on
			// the same authenticated manual regression ingress as the target.
			control := map[string]any{"context": fusion.HTTPContext{SiteID: "demo", TraceID: "control", URI: "/heldout-control"}, "attack_type": "SQLI", "origin": "synthetic"}
			call("POST", "/api/v1/samples", control, true, 200)
			getBefore := call("GET", "/api/v1/samples", nil, true, 200)
			canonicalSamples := func(raw json.RawMessage) []byte {
				t.Helper()
				var data map[string]json.RawMessage
				if err := json.Unmarshal(raw, &data); err != nil {
					t.Fatal(err)
				}
				var rows []fusion.Sample
				if err := json.Unmarshal(data["samples"], &rows); err != nil || len(rows) != 2 {
					t.Fatalf("invalid sample list: %s (%v)", raw, err)
				}
				byID := map[string]fusion.Sample{}
				for _, row := range rows {
					byID[row.ID] = row
				}
				if len(byID) != len(rows) {
					t.Fatal("duplicate sample identity")
				}
				data["samples"], _ = json.Marshal(byID)
				out, err := json.Marshal(data)
				if err != nil {
					t.Fatal(err)
				}
				return out
			}
			exportArgs := map[string]any{"version": "media", "provenance": "synthetic HTTP regression", "license": "internal", "synthetic": true}
			exportBefore := call("POST", "/api/v1/samples/export", exportArgs, true, 200)
			// Closing a completed HTTP request before replacing the center keeps
			// the fixture serialized; no live handler accesses the old instance.
			rt.center.Close()
			rt.center = fusion.NewCenter(options)
			getAfter := call("GET", "/api/v1/samples", nil, true, 200)
			exportAfter := call("POST", "/api/v1/samples/export", exportArgs, true, 200)
			if !bytes.Equal(canonicalSamples(getBefore), canonicalSamples(getAfter)) {
				t.Fatalf("HTTP sample fields changed after archive recovery: %s / %s", getBefore, getAfter)
			}
			if !bytes.Equal(exportBefore, exportAfter) {
				t.Fatalf("HTTP dataset changed after archive recovery: %s / %s", exportBefore, exportAfter)
			}
		})
	}
}
