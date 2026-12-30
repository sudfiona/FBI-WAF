package admin

import (
	"embed"
	"net/http"
	"strings"
)

// embeddedConsole is deliberately self-contained: no CDN, runtime build, or
// network dependency is needed to render the management login screen.
//
//go:embed console/index.html console/*.css console/*.js console/*.svg
var embeddedConsole embed.FS

// serveConsoleAsset serves only the explicitly shipped console assets. Call it
// before API authentication, so the browser can display its own login form.
func serveConsoleAsset(w http.ResponseWriter, r *http.Request) bool {
	if !strings.HasPrefix(r.URL.Path, "/console-assets/") {
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return true
	}
	name := strings.TrimPrefix(r.URL.Path, "/console-assets/")
	types := map[string]string{"console.css": "text/css; charset=utf-8", "api.js": "text/javascript; charset=utf-8", "app.js": "text/javascript; charset=utf-8", "pages.js": "text/javascript; charset=utf-8", "pages_17c.js": "text/javascript; charset=utf-8", "pages_safeline.js": "text/javascript; charset=utf-8", "readonly.js": "text/javascript; charset=utf-8", "ui.js": "text/javascript; charset=utf-8", "brand.svg": "image/svg+xml", "favicon.svg": "image/svg+xml"}
	contentType, ok := types[name]
	if !ok {
		http.NotFound(w, r)
		return true
	}
	data, err := embeddedConsole.ReadFile("console/" + name)
	if err != nil {
		http.NotFound(w, r)
		return true
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
	return true
}

// serveConsoleIndex emits the public shell; all data and mutations still require
// explicit Basic credentials sent by the console's in-memory API client.
func serveConsoleIndex(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	data, err := embeddedConsole.ReadFile("console/index.html")
	if err != nil {
		http.Error(w, "控制台资产不可用", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
}
