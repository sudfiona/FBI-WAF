package site

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"fbiwaf/internal/tx"
)

func isWebSocketUpgrade(req *http.Request) bool {
	if req == nil || req.Method != http.MethodGet {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(req.Header.Get("Upgrade")), "websocket") {
		return false
	}
	for _, tok := range strings.Split(req.Header.Get("Connection"), ",") {
		if strings.EqualFold(strings.TrimSpace(tok), "upgrade") {
			return true
		}
	}
	return false
}

// validateWebSocketOrigin defends against Cross-Site WebSocket Hijacking (CSWSH).
func validateWebSocketOrigin(req *http.Request, s *Site) bool {
	origin := strings.TrimSpace(req.Header.Get("Origin"))
	if origin == "" {
		return true // non-browser native WS clients omit Origin
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	oHost := strings.ToLower(u.Hostname())
	reqHost := strings.ToLower(extractHostnameOnly(req.Host))
	if oHost == reqHost {
		return true
	}
	for _, d := range s.Cfg.Domains {
		dl := strings.ToLower(strings.TrimSpace(d))
		if dl == "*" || dl == oHost {
			return true
		}
		if strings.HasPrefix(dl, "*.") && strings.HasSuffix(oHost, dl[1:]) {
			return true
		}
	}
	for _, ao := range s.Cfg.Hotlink.AllowedOrigins {
		if strings.EqualFold(strings.TrimSpace(ao), oHost) || strings.EqualFold(strings.TrimSpace(ao), origin) {
			return true
		}
	}
	return false
}

// proxyWebSocket performs a secure HTTP/HTTPS WebSocket upgrade tunnel after
// all Phase-1 WAF, ACL, CC, GeoIP, and CSWSH Origin checks have succeeded.
func (r *Runtime) proxyWebSocket(w http.ResponseWriter, req *http.Request, s *Site, t *tx.Transaction, enforce bool, finish func(int, string)) {
	if enforce && !validateWebSocketOrigin(req, s) {
		t.RuleID = "protocol/ws_cswsh_origin"
		t.Msg = "WebSocket Origin 校验失败（防跨站 WebSocket 劫持 CSWSH）"
		finish(http.StatusForbidden, "deny")
		r.blockResponse(w, req, s, http.StatusForbidden, t.Msg)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		finish(http.StatusBadGateway, "error")
		r.blockResponse(w, req, s, http.StatusBadGateway, "当前连接不支持 WebSocket 隧道升级")
		return
	}

	var (
		targetURL  = s.upstream
		targetHost = s.upstream.Host
		basePath   = s.basePath
		node       *upstreamNode
	)
	if s.pool != nil {
		if n, _ := s.pool.Pick(t.RemoteIP.String(), nil); n != nil {
			node = n
			targetURL = n.u
			targetHost = s.pool.ResolveHost(n, req.Host)
			basePath = n.basePath
		}
	}
	if targetURL == nil {
		finish(http.StatusBadGateway, "error")
		r.blockResponse(w, req, s, http.StatusBadGateway, "后端服务不可用")
		return
	}

	dialAddr := targetURL.Host
	if _, _, err := net.SplitHostPort(dialAddr); err != nil {
		if strings.EqualFold(targetURL.Scheme, "https") {
			dialAddr += ":443"
		} else {
			dialAddr += ":80"
		}
	}

	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second, Control: tcpControl}
	var (
		upConn net.Conn
		err    error
	)
	if node != nil {
		node.activeConns.Add(1)
		node.totalRequests.Add(1)
		defer node.activeConns.Add(-1)
	}
	if strings.EqualFold(targetURL.Scheme, "https") {
		tlsCfg := &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: s.Cfg.SSL.BackendTLSInsecure,
		}
		if sni := extractHostnameOnly(targetHost); sni != "" && net.ParseIP(sni) == nil {
			tlsCfg.ServerName = sni
		}
		upConn, err = tls.DialWithDialer(dialer, "tcp", dialAddr, tlsCfg)
	} else {
		upConn, err = dialer.Dial("tcp", dialAddr)
	}
	if err != nil {
		if node != nil {
			node.markFailure(err, time.Now())
		}
		finish(http.StatusBadGateway, "error")
		r.blockResponse(w, req, s, http.StatusBadGateway, "无法连接后端 WebSocket 服务")
		return
	}
	defer upConn.Close()
	if node != nil {
		node.markSuccess(0)
	}

	// Build clean HTTP/1.1 Upgrade request preserving WebSocket handshake headers.
	out := req.Clone(req.Context())
	out.URL.Scheme = targetURL.Scheme
	out.URL.Host = targetURL.Host
	out.URL.Path = joinPath(basePath, req.URL.Path)
	out.Host = targetHost
	out.RequestURI = ""
	ip := t.RemoteIP.String()
	out.Header.Set("X-Real-IP", ip)
	out.Header.Set("X-Forwarded-For", ip)
	out.Header.Set("X-Forwarded-Proto", t.Scheme)
	out.Header.Set("X-Forwarded-Host", req.Host)
	out.Header.Set("X-Trace-ID", t.ID)
	out.Header.Set("Connection", "Upgrade")
	out.Header.Set("Upgrade", "websocket")
	if s.Cfg.OriginAuthSecret != "" {
		SignOriginRequest(out, s.Cfg.ID, s.Cfg.OriginAuthSecret, time.Now())
	}

	if err := out.Write(upConn); err != nil {
		finish(http.StatusBadGateway, "error")
		r.blockResponse(w, req, s, http.StatusBadGateway, "WebSocket 握手转发失败")
		return
	}

	clientConn, clientRW, err := hj.Hijack()
	if err != nil {
		finish(http.StatusBadGateway, "error")
		return
	}
	defer clientConn.Close()

	finish(http.StatusSwitchingProtocols, "pass")

	// Flush any bytes buffered in clientRW to upstream before raw bidirectional relay.
	errCh := make(chan error, 2)
	go func() {
		bufp := copyBufPool.Get().(*[]byte)
		defer copyBufPool.Put(bufp)
		_, e := io.CopyBuffer(upConn, clientRW, *bufp)
		if tc, ok := upConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		errCh <- e
	}()
	go func() {
		bufp := copyBufPool.Get().(*[]byte)
		defer copyBufPool.Put(bufp)
		_, e := io.CopyBuffer(clientConn, upConn, *bufp)
		if tc, ok := clientConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		errCh <- e
	}()
	<-errCh
}
