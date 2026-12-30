package site

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
	"fbiwaf/internal/responsepage"
	"fbiwaf/internal/rules"
	"fbiwaf/internal/tx"
)

func challengePageRuntime(t *testing.T) *Runtime {
	t.Helper()
	logger, err := audit.New(filepath.Join(t.TempDir(), "audit"), 1, 20, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logger.Close() })
	cfg := &config.Config{
		Mode:          config.ModeBlock,
		ResponsePages: responsepage.Config{BrandName: "global-brand"},
		Sites: []config.Site{{
			ID: "challenge-pages", Domains: []string{"challenge.local"}, Upstream: "http://127.0.0.1:1",
			CC: config.CC{Enabled: true, Challenge: true, RPS: 1, Burst: 1},
			ResponsePages: &responsepage.Config{
				BrandName:     "site-brand",
				ChallengeHTML: `<main><h1>{{brand_name}}</h1><p id="s">template-status</p>{{challenge}}</main>`,
				ErrorHTML:     `<main>{{brand_name}}:{{status}}:{{trace_id}}</main>`,
			},
		}},
	}
	rt := New(cfg, rules.New(rules.Options{}), logger)
	t.Cleanup(rt.Close)
	return rt
}

func assertChallengePageError(t *testing.T, w *httptest.ResponseRecorder, status int) {
	t.Helper()
	if w.Code != status || w.Header().Get("X-FBI-WAF") != "error" || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Type") != "text/html; charset=utf-8" {
		t.Fatalf("error response: status=%d headers=%v body=%s", w.Code, w.Header(), w.Body.String())
	}
	if !strings.Contains(w.Header().Get("Content-Security-Policy"), "script-src 'none'") || len(w.Result().Cookies()) != 0 {
		t.Fatalf("error must not allow script or issue clearance: %v", w.Header())
	}
}

func TestChallengePageCustomWidgetAndNonce(t *testing.T) {
	rt := challengePageRuntime(t)
	visitor := `</script><img src=x onerror="alert(1)">&` + "\n\u2028"
	literal, _ := json.Marshal(visitor)
	var previousNonce string
	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodHead} {
		req := httptest.NewRequest(method, "https://challenge.local/private?secret=never-render", nil)
		w := httptest.NewRecorder()
		rt.serveChallengePage(w, req, &tx.Transaction{ID: visitor})
		if w.Code != 429 || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-FBI-WAF") != "challenge" {
			t.Fatalf("challenge response: %d %v", w.Code, w.Header())
		}
		csp := w.Header().Get("Content-Security-Policy")
		match := regexp.MustCompile(`script-src 'nonce-([^']+)'`).FindStringSubmatch(csp)
		if len(match) != 2 {
			t.Fatalf("nonce-only script policy missing: %s", csp)
		}
		nonce, err := base64.StdEncoding.DecodeString(match[1])
		if err != nil || len(nonce) != 24 || match[1] == previousNonce || !strings.Contains(csp, "script-src 'nonce-"+match[1]+"';") {
			t.Fatalf("nonce invalid/reused: %q, err=%v", match[1], err)
		}
		previousNonce = match[1]
		if method == http.MethodHead {
			if w.Body.Len() != 0 || w.Header().Get("Content-Length") == "0" {
				t.Fatal("HEAD challenge must retain representation length without a body")
			}
			continue
		}
		body := w.Body.String()
		for _, required := range []string{"site-brand", "template-status", `<script nonce="` + match[1] + `">`, "var v=" + string(literal), "reloadSafe=" + strconv.FormatBool(method == http.MethodGet), `<button type="button" disabled>`, "<noscript>", `document.currentScript.parentElement`} {
			if !strings.Contains(body, required) {
				t.Fatalf("missing %q in %s", required, body)
			}
		}
		for _, forbidden := range []string{"global-brand", "never-render", "/private", `</script><img`, "onclick="} {
			if strings.Contains(body, forbidden) {
				t.Fatalf("unexpected request data or unsafe output %q", forbidden)
			}
		}
	}
}

type challengeEntropyFailure struct{}

func (challengeEntropyFailure) Read([]byte) (int, error) {
	return 0, errors.New("challenge nonce entropy unavailable")
}

func TestChallengePageNonceFailureReturns503(t *testing.T) {
	rt := challengePageRuntime(t)
	previous := rand.Reader
	rand.Reader = challengeEntropyFailure{}
	defer func() { rand.Reader = previous }()
	w := httptest.NewRecorder()
	rt.serveChallengePage(w, httptest.NewRequest(http.MethodGet, "https://challenge.local/", nil), &tx.Transaction{ID: "fixture-id"})
	assertChallengePageError(t, w, http.StatusServiceUnavailable)
	if strings.Contains(w.Body.String(), "challenge nonce entropy unavailable") || strings.Contains(w.Body.String(), "crypto.subtle") {
		t.Fatal("entropy failure must return a safe error page without partial widget")
	}
}

func TestChallengeEndpointErrorsUseCustomPages(t *testing.T) {
	rt := challengePageRuntime(t)
	s := rt.PickSite("challenge.local")
	for _, tc := range []struct {
		name, endpoint, method, contentType, origin, fetchSite, body string
		length, status                                               int
	}{
		{name: "ticket-missing-visitor", endpoint: "challenge", method: "GET", status: 400},
		{name: "ticket-origin", endpoint: "challenge?v=x", method: "GET", origin: "https://challenge.local", status: 400},
		{name: "ticket-cross-site", endpoint: "challenge?v=x", method: "GET", fetchSite: "cross-site", status: 400},
		{name: "ticket-head", endpoint: "challenge?v=x", method: "HEAD", status: 400},
		{name: "solve-method", endpoint: "solve", method: "GET", status: 403},
		{name: "solve-origin", endpoint: "solve", method: "POST", origin: "https://attacker.local", status: 403},
		{name: "solve-cross-site", endpoint: "solve", method: "POST", fetchSite: "cross-site", status: 403},
		{name: "solve-content-type", endpoint: "solve", method: "POST", contentType: "application/json", status: 415},
		{name: "solve-unknown-length", endpoint: "solve", method: "POST", contentType: "application/x-www-form-urlencoded", length: -1, status: 400},
		{name: "solve-too-large", endpoint: "solve", method: "POST", contentType: "application/x-www-form-urlencoded", length: 513, status: 400},
		{name: "solve-bad-form", endpoint: "solve", method: "POST", contentType: "application/x-www-form-urlencoded", body: "ticket=%ZZ", status: 400},
		{name: "solve-bad-work", endpoint: "solve", method: "POST", contentType: "application/x-www-form-urlencoded", body: "ticket=invalid&solution=0", status: 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, "https://challenge.local/.fbiwaf/"+tc.endpoint, strings.NewReader(tc.body))
			req.Header.Set("Content-Type", tc.contentType)
			req.Header.Set("Origin", tc.origin)
			req.Header.Set("Sec-Fetch-Site", tc.fetchSite)
			req.Header.Set("X-Trace-ID", "trace-fixture")
			if tc.length != 0 {
				req.ContentLength = int64(tc.length)
			}
			w := httptest.NewRecorder()
			if strings.HasPrefix(tc.endpoint, "challenge") {
				rt.serveChallenge(w, req, s)
			} else {
				rt.solveChallenge(w, req, s)
			}
			assertChallengePageError(t, w, tc.status)
			if tc.method == http.MethodHead {
				if w.Body.Len() != 0 {
					t.Fatal("HEAD error must have no body")
				}
			} else if !strings.Contains(w.Body.String(), "site-brand:"+strconv.Itoa(tc.status)+":trace-fixture") {
				t.Fatalf("custom error page missing: %s", w.Body.String())
			}
		})
	}
}
