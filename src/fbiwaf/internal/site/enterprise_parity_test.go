package site

import (
	"bufio"
	"bytes"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
	"fbiwaf/internal/rules"
	"fbiwaf/internal/tx"
)

func TestHoneypotTrapAutoBansScanner(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer origin.Close()

	logger, err := audit.New(filepath.Join(t.TempDir(), "audit"), 1, 100, false)
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()

	cfg := &config.Config{
		Mode:  config.ModeBlock,
		Admin: config.Admin{Secret: "honeypot-test-secret-key-123456"},
		ACL:   config.ACL{Honeypots: []string{"/.env", "/wp-config.php"}},
		CC:    config.CC{Enabled: true, RPS: 100, Burst: 100, AutoBanSec: 600},
		Sites: []config.Site{
			{ID: "hp", Name: "HP", Domains: []string{"hp.local"}, Upstream: origin.URL, Mode: config.ModeBlock, CC: config.CC{Enabled: true, RPS: 100, Burst: 100, AutoBanSec: 600}},
		},
	}
	rt := New(cfg, rules.New(rules.Options{}), logger)
	defer rt.Close()

	// 1. Probing /.env triggers honeypot 403 + auto-ban
	w1 := httptest.NewRecorder()
	req1 := httptest.NewRequest(http.MethodGet, "http://hp.local/.env", nil)
	req1.RemoteAddr = "198.51.100.88:55555"
	rt.ServeHTTP(w1, req1)
	if w1.Code != http.StatusForbidden {
		t.Fatalf("honeypot probe expected 403, got %d", w1.Code)
	}

	// 2. Subsequent normal request from same scanner IP is now auto-banned (429)
	w2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "http://hp.local/", nil)
	req2.RemoteAddr = "198.51.100.88:55556"
	rt.ServeHTTP(w2, req2)
	if w2.Code != http.StatusTooManyRequests {
		t.Fatalf("scanner IP after honeypot hit should be auto-banned (429), got %d", w2.Code)
	}
}

func TestUploadGuardPolyglotDoubleExtSVGAndValidPNG(t *testing.T) {
	makeMultipart := func(filename string, content []byte) (string, []byte) {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		fw, _ := mw.CreateFormFile("file", filename)
		_, _ = fw.Write(content)
		_ = mw.Close()
		return mw.FormDataContentType(), buf.Bytes()
	}

	// 1. Double extension
	ct1, b1 := makeMultipart("avatar.php.jpg", []byte{0xFF, 0xD8, 0xFF, 0xE0})
	if f := InspectMultipartUploads(ct1, b1); f == nil || f.RuleID != "upload/double_extension" {
		t.Fatalf("expected double_extension, got %+v", f)
	}

	// 2. Polyglot webshell inside GIF89a header
	ct2, b2 := makeMultipart("banner.gif", []byte("GIF89a<?php eval($_POST['x']); ?>"))
	if f := InspectMultipartUploads(ct2, b2); f == nil || f.RuleID != "upload/polyglot_webshell" {
		t.Fatalf("expected polyglot_webshell, got %+v", f)
	}

	// 3. SVG XSS
	ct3, b3 := makeMultipart("icon.svg", []byte(`<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"></svg>`))
	if f := InspectMultipartUploads(ct3, b3); f == nil || f.RuleID != "upload/svg_xss" {
		t.Fatalf("expected svg_xss, got %+v", f)
	}

	// 4. ELF binary disguised as PNG
	ct4, b4 := makeMultipart("photo.png", []byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0})
	if f := InspectMultipartUploads(ct4, b4); f == nil || f.RuleID != "upload/magic_byte_spoof" {
		t.Fatalf("expected magic_byte_spoof, got %+v", f)
	}

	// 5. Genuine PNG passes cleanly
	validPNG := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n', 0, 0, 0, 13, 'I', 'H', 'D', 'R'}
	ct5, b5 := makeMultipart("logo.png", validPNG)
	if f := InspectMultipartUploads(ct5, b5); f != nil {
		t.Fatalf("valid PNG should pass cleanly, got %+v", f)
	}
}

func TestPageShieldCookieHardeningMagecartAndSSEStream(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/clean":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "abc"})
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, `<html><script src="https://cdn.trusted.test/app.js"></script></html>`)
		case "/magecart":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, `<html><script src="https://evil-skimmer.attacker/steal.js"></script></html>`)
		case "/sse":
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "data: hello-stream\n\n")
		}
	}))
	defer origin.Close()

	logger, err := audit.New(filepath.Join(t.TempDir(), "audit"), 1, 100, false)
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()

	cfg := &config.Config{
		Mode:  config.ModeBlock,
		Admin: config.Admin{Secret: "pageshield-test-secret-key-12345"},
		Sites: []config.Site{
			{
				ID: "ps", Name: "PS", Domains: []string{"ps.local"}, Upstream: origin.URL, Mode: config.ModeBlock,
				PageShield: &config.PageShieldConfig{
					Enabled:                true,
					HardenCookies:          true,
					CookieSameSite:         "Strict",
					ContentSecurityPolicy:  "default-src 'self'",
					MonitorExternalScripts: true,
					BlockUnauthorized:      true,
					AllowedScriptDomains:   []string{"cdn.trusted.test"},
				},
			},
		},
	}
	rt := New(cfg, rules.New(rules.Options{}), logger)
	defer rt.Close()

	// 1. Clean page: Cookie hardened with HttpOnly + SameSite=Strict + CSP applied
	w1 := httptest.NewRecorder()
	req1 := httptest.NewRequest(http.MethodGet, "https://ps.local/clean", nil)
	req1.Header.Set("X-Forwarded-Proto", "https")
	rt.ServeHTTP(w1, req1)
	if w1.Code != http.StatusOK {
		t.Fatalf("clean page expected 200, got %d", w1.Code)
	}
	sc := w1.Header().Get("Set-Cookie")
	if !strings.Contains(sc, "HttpOnly") || !strings.Contains(sc, "Secure") || !strings.Contains(sc, "SameSite=Strict") {
		t.Fatalf("expected hardened Set-Cookie, got %q", sc)
	}
	if w1.Header().Get("Content-Security-Policy") != "default-src 'self'" {
		t.Fatalf("expected CSP header, got %q", w1.Header().Get("Content-Security-Policy"))
	}

	// 2. Magecart unauthorized external script blocked
	w2 := httptest.NewRecorder()
	rt.ServeHTTP(w2, httptest.NewRequest(http.MethodGet, "http://ps.local/magecart", nil))
	if w2.Code != http.StatusBadGateway {
		t.Fatalf("unauthorized external script expected 502 block, got %d", w2.Code)
	}

	// 3. SSE text/event-stream bypasses 4MiB buffer and streams directly
	w3 := httptest.NewRecorder()
	rt.ServeHTTP(w3, httptest.NewRequest(http.MethodGet, "http://ps.local/sse", nil))
	if w3.Code != http.StatusOK || w3.Header().Get("X-FBI-WAF") != "stream" || !strings.Contains(w3.Body.String(), "hello-stream") {
		t.Fatalf("SSE stream mismatch: code=%d hdr=%q body=%q", w3.Code, w3.Header().Get("X-FBI-WAF"), w3.Body.String())
	}
}

func TestWebSocketCSWSHAndSecureTunnel(t *testing.T) {
	// Raw TCP echo WebSocket-like upstream
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upLn.Close()
	go func() {
		for {
			c, err := upLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				_ = req
				_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
				line, _ := br.ReadString('\n')
				_, _ = io.WriteString(conn, "echo:"+line)
			}(c)
		}
	}()

	logger, err := audit.New(filepath.Join(t.TempDir(), "audit"), 1, 100, false)
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()

	cfg := &config.Config{
		Mode:  config.ModeBlock,
		Admin: config.Admin{Secret: "ws-test-secret-key-1234567890"},
		Sites: []config.Site{
			{ID: "ws", Name: "WS", Domains: []string{"ws.local"}, Upstream: "http://" + upLn.Addr().String(), Mode: config.ModeBlock},
		},
	}
	rt := New(cfg, rules.New(rules.Options{}), logger)
	defer rt.Close()
	gw := httptest.NewServer(rt)
	defer gw.Close()

	// 1. Rogue cross-site Origin rejected (CSWSH defense)
	reqBad, _ := http.NewRequest(http.MethodGet, gw.URL+"/ws", nil)
	reqBad.Host = "ws.local"
	reqBad.Header.Set("Connection", "Upgrade")
	reqBad.Header.Set("Upgrade", "websocket")
	reqBad.Header.Set("Origin", "https://evil.attacker.example")
	respBad, err := gw.Client().Do(reqBad)
	if err != nil {
		t.Fatal(err)
	}
	respBad.Body.Close()
	if respBad.StatusCode != http.StatusForbidden {
		t.Fatalf("CSWSH rogue Origin expected 403, got %d", respBad.StatusCode)
	}

	// 2. Valid same-origin WebSocket tunnel upgrades with 101 and relays bidirectionally
	rawConn, err := net.Dial("tcp", strings.TrimPrefix(gw.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer rawConn.Close()
	_, _ = io.WriteString(rawConn, "GET /ws HTTP/1.1\r\nHost: ws.local\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nOrigin: https://ws.local\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
	br := bufio.NewReader(rawConn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "101") {
		t.Fatalf("expected 101 Switching Protocols, got %q (err=%v)", statusLine, err)
	}
	for {
		l, err := br.ReadString('\n')
		if err != nil || l == "\r\n" {
			break
		}
	}
	_, _ = io.WriteString(rawConn, "ping-frame\n")
	reply, err := br.ReadString('\n')
	if err != nil || reply != "echo:ping-frame\n" {
		t.Fatalf("expected bidirectional relay echo:ping-frame, got %q (err=%v)", reply, err)
	}
}

func BenchmarkTxNewIDParallel(b *testing.B) {
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if id := tx.NewID(); len(id) != 36 {
				b.Fatal(id)
			}
		}
	})
}

func BenchmarkCompiledACLParallel(b *testing.B) {
	acl := compileGlobalACL(config.ACL{
		IPWhitelist: []string{"10.0.0.0/8", "192.168.1.1"},
		IPBlacklist: []string{"203.0.113.0/24", "198.51.100.9"},
		Honeypots:   []string{"/.env", "/wp-config.php", "/phpmyadmin", "/.git/config"},
	})
	ip := netip.MustParseAddr("172.16.5.42")
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if acl.ipWhitelist.contains(ip) || acl.ipBlacklist.contains(ip) {
				b.Fatal("unexpected match")
			}
			if _, hit := acl.matchHoneypot("/api/v1/items"); hit {
				b.Fatal("unexpected honeypot")
			}
		}
	})
}
