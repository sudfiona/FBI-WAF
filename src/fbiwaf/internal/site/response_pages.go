package site

import (
	"crypto/rand"
	"encoding/hex"
	"io"
	"net/http"
	"strconv"

	"fbiwaf/internal/responsepage"
)

// pageBody never receives rule messages or upstream errors. Those belong in the
// audit log, not in a page served to a potentially hostile client.
func (r *Runtime) pageBody(s *Site, kind string, status int, traceID, widget string) []byte {
	var global responsepage.Config
	if cfg := r.Config(); cfg != nil {
		global = cfg.ResponsePages
	}
	var override *responsepage.Config
	if s != nil {
		override = s.Cfg.ResponsePages
	}
	body, err := responsepage.Render(global, override, kind, status, traceID, widget)
	if err != nil {
		// Direct runtime embedders may bypass config validation. A malformed
		// template must not remove the interception or its verification widget.
		body, _ = responsepage.Render(responsepage.Config{}, nil, kind, status, traceID, widget)
	}
	return body
}

func pageHeaders(h http.Header, body []byte, kind, traceID, nonce string) {
	// A replacement page is an independent representation. None of the origin's
	// coding, cache validators, attachment metadata or security policies apply.
	for _, key := range []string{
		"Content-Length", "Content-Encoding", "ETag", "Last-Modified",
		"Content-MD5", "Digest", "Content-Digest", "Repr-Digest",
		"Content-Range", "Accept-Ranges", "Content-Location", "Content-Language",
		"Content-Disposition", "Expires", "Age", "Vary", "Set-Cookie",
		"Content-Security-Policy-Report-Only", "Report-To", "Reporting-Endpoints",
		"Refresh", "Link", "Access-Control-Allow-Origin", "Access-Control-Allow-Credentials",
	} {
		h.Del(key)
	}
	script := "'none'"
	if nonce != "" {
		script = "'nonce-" + nonce + "'"
	}
	h.Set("Content-Security-Policy", "default-src 'none'; script-src "+script+"; style-src 'unsafe-inline'; img-src data: https: http:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Length", strconv.Itoa(len(body)))
	h.Set("X-FBI-WAF", kind)
	if traceID != "" {
		h.Set("X-Trace-ID", traceID)
	}
}

func (r *Runtime) writeResponsePage(w http.ResponseWriter, req *http.Request, s *Site, kind string, status int, traceID, widget, nonce string) {
	if status < 400 || status > 599 {
		status = http.StatusForbidden
	}
	body := r.pageBody(s, kind, status, traceID, widget)
	pageHeaders(w.Header(), body, kind, traceID, nonce)
	w.WriteHeader(status)
	if req.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

// ServeErrorPage is also used by the outer panic boundary before a response has
// been committed. Never trust a caller-supplied X-Trace-ID in that path.
func (r *Runtime) ServeErrorPage(w http.ResponseWriter, req *http.Request, status int) {
	traceID := "unavailable"
	var entropy [16]byte
	if _, err := io.ReadFull(rand.Reader, entropy[:]); err == nil {
		traceID = hex.EncodeToString(entropy[:])
	}
	r.writeResponsePage(w, req, r.PickSite(req.Host), "error", status, traceID, "", "")
}

func (r *Runtime) blockResponse(w http.ResponseWriter, req *http.Request, s *Site, status int, _ string) {
	kind := "block"
	if status >= 500 {
		kind = "error"
	}
	r.writeResponsePage(w, req, s, kind, status, reqID(req), "", "")
}

func reqID(req *http.Request) string { return req.Header.Get("X-Trace-ID") }
