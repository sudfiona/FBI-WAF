package admin

import "net/http"

// handleUI serves a public, data-free shell. Every API request is authenticated
// separately; credentials live only in the browser client's memory.
func (s *Server) handleUI(w http.ResponseWriter, r *http.Request) {
	if serveConsoleAsset(w, r) {
		return
	}
	if r.URL.Path != "/" && r.URL.Path != "/index.html" {
		http.NotFound(w, r)
		return
	}
	serveConsoleIndex(w, r)
}
