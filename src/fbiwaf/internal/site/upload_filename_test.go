package site

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
	"fbiwaf/internal/fusion"
	"fbiwaf/internal/rules"
)

func uploadFilenameBody(disposition string) []byte {
	return []byte("--upload-wire\r\nContent-Disposition: form-data; name=upload; filename=first.png\r\nContent-Type: image/png\r\n\r\n\x89PNG\x00first\r\n--upload-wire\r\nContent-Disposition: form-data; name=upload; " + disposition + "\r\nContent-Type: image/png\r\n\r\n\x89PNG\x00payload\r\n--upload-wire--\r\n")
}

// This tests the multipart filename inspection view within the body inspection
// prefix (at most 8 MiB), not complete upload validation or safe origin storage.
func TestUploadFilenameGateway(t *testing.T) {
	for _, tc := range []struct {
		name, disposition, match string
		block                    bool
	}{
		{"parent_slash", `filename="../unsafe.txt"`, "../unsafe.txt", true},
		{"parent_backslash", `filename="..\\unsafe.txt"`, `..\unsafe.txt`, true},
		{"nested_slash", `filename="a/../unsafe.txt"`, "a/../unsafe.txt", true},
		{"nested_backslash", `filename="a\\..\\unsafe.txt"`, `a\..\unsafe.txt`, true},
		{"directory_preserved", `filename="album/photo.png"`, "album/photo.png", true},
		{"utf8_extended_parent", `filename="fallback.png"; filename*=UTF-8''..%2F%E4%B8%AD%E6%96%87.txt`, "../中文.txt", true},
		{"normal_png", `filename="photo.png"`, "../unsafe.txt", false},
		{"normal_chinese", `filename="中文图片.png"`, "../unsafe.txt", false},
		{"normal_quoted", `filename="photo \"summer\".png"`, "../unsafe.txt", false},
		{"normal_extended_utf8", `filename*=UTF-8''%E4%B8%AD%E6%96%87.png`, "../unsafe.txt", false},
	} {
		for _, fused := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/fusion_%t", tc.name, fused), func(t *testing.T) {
				var calls atomic.Int32
				const contentType = `multipart/form-data; boundary="upload-wire"`
				origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					got, err := io.ReadAll(r.Body)
					if err != nil {
						t.Errorf("origin read upload: %v", err)
					}
					w.Header().Set("X-Origin-Content-Type", r.Header.Get("Content-Type"))
					_, _ = w.Write(got)
				}))
				t.Cleanup(origin.Close)
				logger, err := audit.New(t.TempDir(), 1, 100, false)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = logger.Close() })
				engine := rules.New(rules.Options{})
				engine.Load(map[string]string{"upload.conf": fmt.Sprintf(`SecRule FILES_NAMES:upload "@streq %s" "id:918040,phase:2,deny,status:403,log,t:none,msg:'upload filename fixture',severity:'CRITICAL',setvar:tx.inbound_anomaly_score=+5"`, tc.match)})
				if errs := engine.Stats().Errors; len(errs) != 0 {
					t.Fatal(errs)
				}
				var policy *fusion.Policy
				if fused {
					p := fusion.DefaultPolicy()
					p.EnableSemantic = false
					p.AutoBanTTLSec = 0
					policy = &p
				}
				rt := New(&config.Config{Mode: "block", Sites: []config.Site{{ID: "upload", Domains: []string{"*"}, Upstream: origin.URL, Fusion: policy}}}, engine, logger)
				t.Cleanup(rt.Close)
				gateway := httptest.NewServer(rt)
				t.Cleanup(gateway.Close)
				client := gateway.Client()
				client.Timeout = 5 * time.Second
				send := func(path string, body []byte, block bool) {
					t.Helper()
					before := calls.Load()
					req, err := http.NewRequest(http.MethodPost, gateway.URL+path, bytes.NewReader(body))
					if err != nil {
						t.Fatal(err)
					}
					req.Header.Set("Content-Type", contentType)
					resp, err := client.Do(req)
					if err != nil {
						t.Fatal(err)
					}
					result, err := io.ReadAll(resp.Body)
					_ = resp.Body.Close()
					wantStatus, wantCalls := http.StatusOK, before+1
					if block {
						wantStatus, wantCalls = http.StatusForbidden, before
					}
					if err != nil || resp.StatusCode != wantStatus || calls.Load() != wantCalls {
						t.Errorf("upload %s: status=%d want=%d origin_calls=%d want=%d read_error=%v", path, resp.StatusCode, wantStatus, calls.Load(), wantCalls, err)
					}
					if !block && (!bytes.Equal(result, body) || resp.Header.Get("X-Origin-Content-Type") != contentType) {
						t.Errorf("origin upload changed: body_equal=%t content_type=%q", bytes.Equal(result, body), resp.Header.Get("X-Origin-Content-Type"))
					}
				}
				body := uploadFilenameBody(tc.disposition)
				send("/upload/filename", body, tc.block)
				// The same connection/IP remains usable after a filename hit.
				send("/upload/filename", uploadFilenameBody(`filename="recovery.png"`), false)
				gateway.Close() // Wait for all request audit writes.
				events := logger.Recent(10)
				if len(events) != 2 {
					t.Fatalf("expected two request audits, got %+v", events)
				}
				var hits int
				for _, event := range events {
					if event.ClientIP != "127.0.0.1" {
						t.Errorf("upload fixture changed client IP: %q", event.ClientIP)
					}
					if event.RuleID != "" {
						hits++
						if !tc.block || event.RuleID != "918040" || event.ScoreOnly || event.Findings != 1 || event.Status != 403 || (event.Action != "deny" && event.Action != "block") {
							t.Errorf("filename rule identity/action lost: %+v", event)
						}
					} else if event.Status != 200 || event.Findings != 0 || event.Score != 0 || event.Action != "pass" {
						t.Errorf("normal upload gained detection effects: %+v", event)
					}
				}
				if (hits == 1) != tc.block || hits > 1 {
					t.Errorf("matching audit count=%d want_block=%t", hits, tc.block)
				}
				if bans := rt.Fusion().Bans(); len(bans) != 0 {
					t.Errorf("upload fixture created IP bans: %+v", bans)
				}
			})
		}
	}
}
