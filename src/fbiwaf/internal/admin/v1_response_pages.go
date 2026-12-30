package admin

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"strings"
	"sync"
	"time"

	"fbiwaf/internal/config"
	"fbiwaf/internal/responsepage"
)

type previewEntry struct {
	pages     map[string][]byte
	expiresAt time.Time
}

var (
	previewMu    sync.Mutex
	previewStore = map[string]previewEntry{}
)

func storePreview(pages map[string][]byte) string {
	var raw [16]byte
	_, _ = rand.Read(raw[:])
	token := hex.EncodeToString(raw[:])
	now := time.Now()
	previewMu.Lock()
	defer previewMu.Unlock()
	for k, v := range previewStore {
		if now.After(v.expiresAt) {
			delete(previewStore, k)
		}
	}
	if len(previewStore) >= 16 {
		previewStore = map[string]previewEntry{}
	}
	previewStore[token] = previewEntry{
		pages:     pages,
		expiresAt: now.Add(2 * time.Minute),
	}
	return token
}

func loadPreview(token, kind string) ([]byte, bool) {
	if len(token) != 32 {
		return nil, false
	}
	previewMu.Lock()
	defer previewMu.Unlock()
	ent, ok := previewStore[token]
	if !ok || time.Now().After(ent.expiresAt) {
		delete(previewStore, token)
		return nil, false
	}
	body, ok := ent.pages[kind]
	return body, ok
}

// handleResponsePagePreview serves GET /console-preview/<token>/<kind> with an
// independent sandboxed CSP (script-src 'none'; style-src 'unsafe-inline') so
// preview iframes render SafeLine-style CSS cleanly without relaxing the main
// console's own strict style-src 'self' CSP.
func (s *Server) handleResponsePagePreview(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodGet, http.MethodHead) {
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/console-preview/")
	token, kind, ok := strings.Cut(rest, "/")
	if !ok || (kind != "block" && kind != "error" && kind != "challenge") {
		http.NotFound(w, r)
		return
	}
	body, found := loadPreview(token, kind)
	if !found {
		http.NotFound(w, r)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "SAMEORIGIN")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'none'; style-src 'unsafe-inline'; img-src data: https: http:; base-uri 'none'; form-action 'none'; frame-ancestors 'self'; object-src 'none'")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

// v1ResponsePages updates only the global theme, so editing it does not require
// clients to download and resend all site configuration and inline templates.
func (s *Server) v1ResponsePages(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, http.MethodGet, http.MethodPut) {
		return
	}
	if r.Method == http.MethodGet {
		v1JSON(w, http.StatusOK, "ok", s.rt.Config().ResponsePages)
		return
	}
	var pages responsepage.Config
	if !v1Decode(w, r, &pages) {
		return
	}
	if err := responsepage.Validate(pages); err != nil {
		v1Error(w, http.StatusBadRequest, err.Error())
		return
	}
	err := s.mutate(func(c *config.Config) error {
		c.ResponsePages = pages
		return nil
	})
	s.v1Mutation(w, err, pages)
}

const previewChallengePlaceholder = `<style>@keyframes fbiSpin{to{transform:rotate(360deg)}}@keyframes fbiProg{0%{transform:translateX(-100%)}100%{transform:translateX(260%)}}</style><div style="text-align:center;padding:18px 20px;border-radius:12px;background:var(--soft,#f6f8fb);border:1px solid var(--line,#e5e8ef)"><div style="width:34px;height:34px;border:3px solid rgba(0,181,120,.2);border-top-color:var(--accent,#00b578);border-radius:50%;margin:0 auto 10px;animation:fbiSpin .85s linear infinite"></div><div style="font-size:13.5px;font-weight:600">正在进行人机安全校验…</div><div style="font-size:12px;color:var(--muted,#86909c);margin:4px 0 12px">运行时自动注入无感 PoW 防重放校验器</div><div style="height:4px;border-radius:99px;background:rgba(0,181,120,.14);overflow:hidden;max-width:220px;margin:0 auto"><div style="width:42%;height:100%;border-radius:99px;background:var(--accent,#00b578);animation:fbiProg 1.6s ease-in-out infinite"></div></div></div>`

// v1ResponsePagesPreview handles POST /api/v1/response-pages/preview and GET
// (GET returns editable SafeLine-style starter HTML templates; POST renders
// live sandbox-safe previews of block/error/challenge pages without mutating config).
func (s *Server) v1ResponsePagesPreview(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, http.MethodGet, http.MethodPost) {
		return
	}
	starters := map[string]string{
		"block_html":     responsepage.StarterHTML("block"),
		"error_html":     responsepage.StarterHTML("error"),
		"challenge_html": responsepage.StarterHTML("challenge"),
	}
	if r.Method == http.MethodGet {
		v1JSON(w, http.StatusOK, "ok", map[string]any{"starters": starters})
		return
	}
	var in struct {
		Config *responsepage.Config `json:"config"`
	}
	if !v1Decode(w, r, &in) {
		return
	}
	var global responsepage.Config
	if cfg := s.rt.Config(); cfg != nil {
		global = cfg.ResponsePages
	}
	if in.Config != nil {
		if err := responsepage.Validate(*in.Config); err != nil {
			v1Error(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	blockHTML, err := responsepage.Render(global, in.Config, "block", http.StatusForbidden, "fbi-preview-9f2a8c1d", "")
	if err != nil {
		v1Error(w, http.StatusBadRequest, err.Error())
		return
	}
	errorHTML, err := responsepage.Render(global, in.Config, "error", http.StatusBadGateway, "fbi-preview-9f2a8c1d", "")
	if err != nil {
		v1Error(w, http.StatusBadRequest, err.Error())
		return
	}
	challengeHTML, err := responsepage.Render(global, in.Config, "challenge", http.StatusTooManyRequests, "fbi-preview-9f2a8c1d", previewChallengePlaceholder)
	if err != nil {
		v1Error(w, http.StatusBadRequest, err.Error())
		return
	}
	token := storePreview(map[string][]byte{
		"block":     blockHTML,
		"error":     errorHTML,
		"challenge": challengeHTML,
	})
	v1JSON(w, http.StatusOK, "ok", map[string]any{
		"preview_token": token,
		"block":         string(blockHTML),
		"error":         string(errorHTML),
		"challenge":     string(challengeHTML),
		"starters":      starters,
	})
}
