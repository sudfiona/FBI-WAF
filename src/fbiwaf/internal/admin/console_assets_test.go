package admin

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestConsoleReadOnlyAsset(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		w := httptest.NewRecorder()
		if !serveConsoleAsset(w, httptest.NewRequest(method, "/console-assets/readonly.js", nil)) {
			t.Fatal("readonly asset not handled")
		}
		if w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/javascript") || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("unexpected response: %d %v", w.Code, w.Header())
		}
		if method == http.MethodHead && w.Body.Len() != 0 {
			t.Fatal("HEAD emitted body")
		}
		if method == http.MethodGet && !strings.Contains(w.Body.String(), "renderReadOnlyPage") {
			t.Fatal("missing embedded renderer")
		}
	}
	for _, path := range []string{"/console-assets/qa/readonly-contract.mjs", "/console-assets/../readonly.js"} {
		w := httptest.NewRecorder()
		serveConsoleAsset(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusNotFound {
			t.Fatalf("unexpected public asset %q: %d", path, w.Code)
		}
	}
	w := httptest.NewRecorder()
	serveConsoleAsset(w, httptest.NewRequest(http.MethodPost, "/console-assets/readonly.js", nil))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST: %d", w.Code)
	}
}

func TestConsoleSafeLineAssetsEmbedded(t *testing.T) {
	w := httptest.NewRecorder()
	if !serveConsoleAsset(w, httptest.NewRequest(http.MethodGet, "/console-assets/pages_safeline.js", nil)) {
		t.Fatal("pages_safeline.js not served")
	}
	if w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/javascript") {
		t.Fatalf("unexpected pages_safeline.js response: %d %v", w.Code, w.Header())
	}
	body := w.Body.String()
	for _, needle := range []string{"renderPageSafeLine", "pageInfoSafeLine", "site_detail", "cms_patches", "geo_bot", "approvals", "policy_ir"} {
		if !strings.Contains(body, needle) {
			t.Fatalf("pages_safeline.js missing expected symbol %q", needle)
		}
	}

	wCSS := httptest.NewRecorder()
	if !serveConsoleAsset(wCSS, httptest.NewRequest(http.MethodGet, "/console-assets/console.css", nil)) {
		t.Fatal("console.css not served")
	}
	if !strings.Contains(wCSS.Body.String(), "#00b578") || !strings.Contains(wCSS.Body.String(), `[data-theme="dark"]`) {
		t.Fatal("console.css missing SafeLine emerald tokens or dark theme")
	}
}
