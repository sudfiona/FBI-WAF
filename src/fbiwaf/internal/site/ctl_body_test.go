package site

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
	"fbiwaf/internal/fusion"
	"fbiwaf/internal/rules"
)

// The origin echoes bytes observed over a real HTTP connection. Off controls the
// rules' inspection view; it must not consume, truncate, or rewrite the request.
func ctlBodyGateway(t *testing.T, ruleText string, fused bool) (*Runtime, *httptest.Server, *atomic.Int32) {
	t.Helper()
	calls := new(atomic.Int32)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		calls.Add(1)
		body, err := io.ReadAll(req.Body)
		if err != nil {
			t.Errorf("origin read: %v", err)
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("X-Origin-Content-Type", req.Header.Get("Content-Type"))
		w.Header().Set("X-Origin-URI", req.RequestURI)
		_, _ = w.Write(body)
	}))
	t.Cleanup(origin.Close)
	logger, err := audit.New(t.TempDir(), 1, 100, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logger.Close() })
	engine := rules.New(rules.Options{})
	engine.Load(map[string]string{"ctl-body.conf": ruleText})
	if errs := engine.Stats().Errors; len(errs) != 0 {
		t.Fatal(errs)
	}
	var policy *fusion.Policy
	if fused {
		p := fusion.DefaultPolicy()
		p.EnableSemantic, p.EnableCMSHarden, p.EnableBotCC = false, false, false
		p.EnableResponseDetect, p.EnableRASP, p.EnableHIPS = false, false, false
		p.AutoBanTTLSec = 0
		policy = &p
	}
	cfg := &config.Config{Mode: "block", Sites: []config.Site{{ID: "ctl-body", Domains: []string{"*"}, Upstream: origin.URL, Fusion: policy}}}
	rt := New(cfg, engine, logger)
	t.Cleanup(rt.Close)
	gateway := httptest.NewServer(rt)
	t.Cleanup(gateway.Close)
	gateway.Client().Timeout = 5 * time.Second
	return rt, gateway, calls
}

func ctlBodyExchange(t *testing.T, gateway *httptest.Server, calls *atomic.Int32, uri, payload, contentType, cookie, header string, block bool) int {
	t.Helper()
	before := calls.Load()
	req, err := http.NewRequest(http.MethodPost, gateway.URL+uri, strings.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Cookie", cookie)
	req.Header.Set("X-Body-Control", header)
	resp, err := gateway.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	wantStatus, wantCalls := http.StatusOK, before+1
	if block {
		wantStatus, wantCalls = http.StatusForbidden, before
	}
	if err != nil || resp.StatusCode != wantStatus || calls.Load() != wantCalls {
		t.Errorf("uri=%q status=%d want=%d origin_calls=%d want=%d read=%v", uri, resp.StatusCode, wantStatus, calls.Load(), wantCalls, err)
	}
	if !block && resp.StatusCode == http.StatusOK && (!bytes.Equal(body, []byte(payload)) || resp.Header.Get("X-Origin-Content-Type") != contentType || resp.Header.Get("X-Origin-URI") != uri) {
		t.Errorf("origin request changed: bytes_equal=%t content_type=%q want=%q uri=%q want=%q", bytes.Equal(body, []byte(payload)), resp.Header.Get("X-Origin-Content-Type"), contentType, resp.Header.Get("X-Origin-URI"), uri)
	}
	return resp.StatusCode
}

func TestCtlRequestBodyAccessGatewayVisibility(t *testing.T) {
	const token = "round56bodytoken"
	const form = "round56bodytoken=round56bodytoken"
	const jsonBody = `{"round56bodytoken":"round56bodytoken"}`
	const multipartType = `multipart/form-data; boundary="round56-wire"`
	const multipartBody = "--round56-wire\r\nContent-Disposition: form-data; name=round56bodytoken\r\n\r\nround56bodytoken\r\n--round56-wire\r\nContent-Disposition: form-data; name=round56bodytoken; filename=round56bodytoken.bin\r\nContent-Type: application/octet-stream\r\n\r\nround56bodytoken\x00\xff\r\n--round56-wire--\r\n"
	requests, actualBlocked := 0, 0
	defer func() { t.Logf("body visibility real_HTTP_POST=%d actual_403=%d", requests, actualBlocked) }()
	for _, tc := range []struct {
		name, variable, operator, payload, contentType string
	}{
		{"form_args", "ARGS", "@contains " + token, form, "application/x-www-form-urlencoded; charset=UTF-8"},
		{"form_post_alias", "ARGS_POST", "@contains " + token, form, "application/x-www-form-urlencoded"},
		{"form_names", "ARGS_NAMES", "@contains " + token, form, "application/x-www-form-urlencoded"},
		{"form_count", "ARGS_COUNT", "@gt 2", form, "application/x-www-form-urlencoded"},
		{"json_args", "ARGS", "@contains " + token, jsonBody, "application/json; charset=utf-8"},
		{"json_names", "ARGS_NAMES", "@contains " + token, jsonBody, "application/json"},
		{"json_count", "ARGS_COUNT", "@gt 2", jsonBody, "application/json"},
		{"multipart_args", "ARGS", "@contains " + token, multipartBody, multipartType},
		{"multipart_names", "ARGS_NAMES", "@contains " + token, multipartBody, multipartType},
		{"multipart_count", "ARGS_COUNT", "@gt 2", multipartBody, multipartType},
		{"multipart_fields", "FILES", "@contains " + token, multipartBody, multipartType},
		{"multipart_filename", "FILES_NAMES", "@contains " + token, multipartBody, multipartType},
		{"multipart_sizes", "FILES_SIZES", "@gt 0", multipartBody, multipartType},
		{"raw_body", "REQUEST_BODY", "@contains " + token, "raw " + token + "\x00\xff tail", "application/octet-stream"},
		{"body_length", "REQUEST_BODY_LENGTH", "@gt 0", form, "application/x-www-form-urlencoded"},
	} {
		for _, fused := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/fusion_%t", tc.name, fused), func(t *testing.T) {
				// The first root prewarms exactly the same variable/transform cache
				// key as the later deny. A cached On view must not survive Off.
				text := fmt.Sprintf(`SecRule %s "@streq never-match-round56" "id:918500,phase:2,pass,noscore,t:none"`, tc.variable) + "\n" +
					`SecRule REQUEST_URI "@beginsWith /off" "id:918501,phase:2,pass,noscore,ctl:requestBodyAccess=Off"` + "\n" +
					`SecRule REQUEST_URI "@beginsWith /off-restore" "id:918506,phase:2,pass,noscore,ctl:requestBodyAccess=On"` + "\n" +
					fmt.Sprintf(`SecRule %s "%s" "id:918502,phase:2,deny,status:403,severity:'CRITICAL',t:none"`, tc.variable, tc.operator) + "\n" +
					`SecRule ARGS_GET:q "@streq querydeny" "id:918503,phase:2,deny,status:403,severity:'CRITICAL'"` + "\n" +
					`SecRule REQUEST_COOKIES:session "@streq cookiedeny" "id:918504,phase:2,deny,status:403,severity:'CRITICAL'"` + "\n" +
					`SecRule REQUEST_HEADERS:X-Body-Control "@streq headerdeny" "id:918505,phase:2,deny,status:403,severity:'CRITICAL'"`
				rt, gateway, calls := ctlBodyGateway(t, text, fused)
				wantRule := map[string]string{}
				for _, step := range []struct {
					path, query, cookie, header, ruleID string
					block                               bool
				}{
					{"/visible-before", "safe", "safe", "", "918502", true},
					{"/off", "safe", "safe", "", "", false},
					{"/visible-after", "safe", "safe", "", "918502", true},
					{"/off-restore", "safe", "safe", "", "918502", true},
					{"/off-again", "safe", "safe", "", "", false},
					{"/off-query", "querydeny", "safe", "", "918503", true},
					{"/off-cookie", "safe", "cookiedeny", "", "918504", true},
					{"/off-header", "safe", "safe", "headerdeny", "918505", true},
				} {
					uri := step.path + "?q=" + step.query
					wantRule[uri] = step.ruleID
					requests++
					if ctlBodyExchange(t, gateway, calls, uri, tc.payload, tc.contentType, "session="+step.cookie, step.header, step.block) == http.StatusForbidden {
						actualBlocked++
					}
				}
				gateway.Close() // Drain handlers before examining audit effects.
				events := rt.Log().Recent(20)
				if len(events) != 8 {
					t.Errorf("request audits=%d want=8", len(events))
				}
				for _, event := range events {
					if event.Status == 403 && (event.Score != 5 || event.ScoreOnly || event.RuleID != wantRule[event.URI]) {
						t.Errorf("deny identity or score changed: %+v", event)
					}
					if event.Status == 200 && event.Score != 0 {
						t.Errorf("hidden body leaked rule score: %+v", event)
					}
				}
				if bans := rt.Fusion().Bans(); len(bans) != 0 {
					t.Errorf("body fixture created bans: %+v", bans)
				}
			})
		}
	}
}
