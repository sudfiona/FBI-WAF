package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type testPKI struct {
	cfg    Config
	server tls.Certificate
	pool   *x509.CertPool
}

func makePKI(t *testing.T) testPKI {
	t.Helper()
	dir := t.TempDir()
	now := time.Now()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, e := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	caDER := der
	ca, e = x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	issue := func(serial int64, client bool) (tls.Certificate, []byte, []byte) {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
		if client {
			u, _ := url.Parse("spiffe://fbiwaf/site/site1/probe/probe1")
			leaf.URIs = []*url.URL{u}
			leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		} else {
			leaf.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
			leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		}
		d, err := x509.CreateCertificate(rand.Reader, leaf, ca, &k.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		kd, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		cp, kp := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd})
		pair, err := tls.X509KeyPair(cp, kp)
		if err != nil {
			t.Fatal(err)
		}
		return pair, cp, kp
	}
	server, _, _ := issue(2, false)
	_, cp, kp := issue(3, true)
	cfg := Config{SiteID: "site1", ProbeID: "probe1", CertFile: filepath.Join(dir, "cert.pem"), KeyFile: filepath.Join(dir, "key.pem"), CAFile: filepath.Join(dir, "ca.pem"), SpoolDir: filepath.Join(dir, "spool"), Timeout: time.Second}
	for path, data := range map[string][]byte{cfg.CertFile: cp, cfg.KeyFile: kp, cfg.CAFile: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})} {
		if e := os.WriteFile(path, data, 0600); e != nil {
			t.Fatal(e)
		}
	}
	return testPKI{cfg, server, pool}
}
func startServer(t *testing.T, p testPKI, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	s := httptest.NewUnstartedServer(h)
	s.Config.ErrorLog = nil
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{p.server}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: p.pool}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}
func closeClient(t *testing.T, c *Client) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if e := c.Close(ctx); e != nil {
		t.Fatal(e)
	}
}
func validEvent() Event {
	return Event{TraceID: "trace-1", ClientIP: "203.0.113.1", RiskLevel: High, HookType: "sql_exec"}
}

func TestMTLSHeartbeatAndReportIntegration(t *testing.T) {
	p := makePKI(t)
	var mu sync.Mutex
	routes := []string{}
	var got Event
	s := startServer(t, p, func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || r.TLS.Version < tls.VersionTLS12 {
			t.Error("missing verified client TLS identity")
		}
		if r.TLS.VerifiedChains[0][0].URIs[0].String() != "spiffe://fbiwaf/site/site1/probe/probe1" {
			t.Error("incorrect identity")
		}
		mu.Lock()
		routes = append(routes, r.URL.Path)
		mu.Unlock()
		if r.URL.Path == "/api/v1/rasp/heartbeat" {
			json.NewEncoder(w).Encode(map[string]any{"code": 200, "data": map[string]any{"id": "probe1", "site_id": "site1", "block_enabled": true}})
			return
		}
		if e := json.NewDecoder(r.Body).Decode(&got); e != nil {
			t.Error(e)
		}
		json.NewEncoder(w).Encode(map[string]any{"code": 200, "data": map[string]any{"accepted": true, "event_id": got.EventID}})
	})
	p.cfg.Endpoint = s.URL
	c, e := New(p.cfg)
	if e != nil {
		t.Fatal(e)
	}
	// Require the heartbeat ACK before testing the two-route integration.
	// Close is otherwise allowed to cancel a heartbeat that has not arrived yet.
	deadline := time.Now().Add(time.Second)
	for c.grantUntil.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if c.grantUntil.Load() == 0 {
		closeClient(t, c)
		t.Fatal("heartbeat acknowledgement not received")
	}
	if e = c.Report(validEvent()); e != nil {
		t.Fatal(e)
	}
	closeClient(t, c)
	mu.Lock()
	defer mu.Unlock()
	if len(routes) != 2 {
		t.Fatal(routes)
	}
	if got.ProbeID != "probe1" || got.SiteID != "site1" || !got.IsMirrorTraffic || got.ActionBlocked {
		t.Fatalf("unsafe observe event: %+v", got)
	}
	if st := c.Stats(); st.Delivered != 1 || st.Failed != 0 {
		t.Fatal(st)
	}
	if e := c.Report(validEvent()); !errors.Is(e, ErrClosed) {
		t.Fatal(e)
	}
}
func TestTLSAndConfigFailClosed(t *testing.T) {
	p := makePKI(t)
	p.cfg.Endpoint = "https://127.0.0.1"
	for _, mutate := range []func(*Config){func(c *Config) { c.Endpoint = "http://127.0.0.1" }, func(c *Config) { c.CertFile = "" }, func(c *Config) { c.ProbeID = "wrong" }, func(c *Config) { c.CAFile = c.KeyFile }, func(c *Config) { c.Endpoint = "https://user:secret@localhost" }, func(c *Config) { c.QueueCapacity = 4097 }, func(c *Config) { c.MaxEventBytes = 65537 }, func(c *Config) { c.Timeout = time.Minute }, func(c *Config) { c.HeartbeatInterval = time.Millisecond }} {
		cfg := p.cfg
		mutate(&cfg)
		if c, e := New(cfg); e == nil {
			closeClient(t, c)
			t.Fatal("invalid configuration accepted")
		}
	}
	tc, e := clientTLS(p.cfg)
	if e != nil {
		t.Fatal(e)
	}
	if tc.InsecureSkipVerify || tc.MinVersion < tls.VersionTLS12 {
		t.Fatal("insecure TLS")
	}
}
func TestWrongCAAndHostnameRejected(t *testing.T) {
	p := makePKI(t)
	s := startServer(t, p, func(w http.ResponseWriter, r *http.Request) { t.Error("untrusted connection reached handler") })
	wrong := makePKI(t)
	p.cfg.CAFile = wrong.cfg.CAFile
	p.cfg.Endpoint = s.URL
	c, e := New(p.cfg)
	if e != nil {
		t.Fatal(e)
	}
	// Force a real authenticated delivery attempt before closing. A heartbeat
	// that Close cancels before TLS completes is not evidence of trust either way.
	if e := c.Report(validEvent()); e != nil {
		t.Fatal(e)
	}
	closeClient(t, c)
	if c.Stats().Failed == 0 {
		t.Fatal("untrusted server accepted")
	}
	p.cfg.CAFile = wrong.cfg.CAFile // hostname check independently via direct transport
	tc, e := clientTLS(wrong.cfg)
	if e != nil {
		t.Fatal(e)
	}
	tc.RootCAs = p.pool
	tc.ServerName = "wrong-host.invalid"
	h := &http.Client{Transport: &http.Transport{TLSClientConfig: tc}, Timeout: time.Second}
	defer h.CloseIdleConnections()
	if resp, e := h.Get(s.URL); e == nil {
		resp.Body.Close()
		t.Fatal("wrong server name accepted")
	}
}
func TestReportLimitsQueueAndFailure(t *testing.T) {
	c := &Client{cfg: Config{SiteID: "site1", ProbeID: "probe1", Mode: Observe, MaxEventBytes: 512}, queue: make(chan packet, 1)}
	if e := c.Report(validEvent()); e != nil {
		t.Fatal(e)
	}
	if e := c.Report(validEvent()); !errors.Is(e, ErrQueueFull) {
		t.Fatal(e)
	}
	event := validEvent()
	event.Statement = strings.Repeat("x", 513)
	if e := c.Report(event); !errors.Is(e, ErrTooLarge) {
		t.Fatal(e)
	}
	if c.Stats().Dropped != 2 {
		t.Fatal(c.Stats())
	}
	event = validEvent()
	event.ClientIP = "not-ip"
	if c.Report(event) == nil {
		t.Fatal("bad IP accepted")
	}
	p := makePKI(t)
	heartbeatDone := make(chan struct{})
	s := startServer(t, p, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/rasp/heartbeat" {
			defer close(heartbeatDone)
		}
		w.WriteHeader(503)
		io.WriteString(w, "secret should never be returned")
	})
	p.cfg.Endpoint = s.URL
	real, e := New(p.cfg)
	if e != nil {
		t.Fatal(e)
	}
	real.Report(validEvent())
	select {
	case <-heartbeatDone:
	case <-time.After(time.Second):
		t.Fatal("heartbeat did not reach rejection handler")
	}
	// Wait for the client to consume the rejection before Close cancels its
	// heartbeat context; the exact two-failure assertion below is unchanged.
	deadline := time.Now().Add(time.Second)
	for real.Stats().Failed == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	closeClient(t, real)
	if real.Stats().Failed != 2 || real.Stats().Delivered != 0 {
		t.Fatal(real.Stats())
	}
}
func TestPostRedirectSizeAndTimeout(t *testing.T) {
	p := makePKI(t)
	s := startServer(t, p, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "http://127.0.0.1/secret", http.StatusFound)
		case "/large":
			io.WriteString(w, strings.Repeat("x", 16385))
		case "/slow":
			<-r.Context().Done()
		}
	})
	p.cfg.Endpoint = s.URL
	tc, e := clientTLS(p.cfg)
	if e != nil {
		t.Fatal(e)
	}
	c := &Client{cfg: p.cfg, http: &http.Client{Transport: &http.Transport{TLSClientConfig: tc}, Timeout: 50 * time.Millisecond, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect denied") }}}
	defer c.http.CloseIdleConnections()
	for _, k := range []string{"redirect", "large", "slow"} {
		if _, e := c.post(context.Background(), "/"+k, nil); e == nil {
			t.Fatal(k, "accepted")
		}
	}
}

type fakeDB struct{ execs, queries int }

func (d *fakeDB) ExecContext(context.Context, string, ...any) (sql.Result, error) {
	d.execs++
	return nil, nil
}
func (d *fakeDB) QueryContext(context.Context, string, ...any) (*sql.Rows, error) {
	d.queries++
	return nil, nil
}
func TestHooksBlockObserveRedactAndMirror(t *testing.T) {
	c := &Client{cfg: Config{SiteID: "site1", ProbeID: "probe1", Mode: Block, MaxEventBytes: 8192}, queue: make(chan packet, 16)}
	db := &fakeDB{}
	ctx, e := WithRequest(context.Background(), Metadata{TraceID: "request-1", ClientIP: "203.0.113.2"})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = c.SQLExec(ctx, db, Assessment{}, "SELECT secret FROM users WHERE id=1 OR 1=1"); !errors.Is(e, ErrBlocked) || db.execs != 0 {
		t.Fatal(e, db)
	}
	if _, e = c.SQLQuery(ctx, db, Assessment{Critical, "caller-rule"}, "SELECT ?", "sensitive-argument"); !errors.Is(e, ErrBlocked) || db.queries != 0 {
		t.Fatal(e, db)
	}
	if e = c.ExecCommand(ctx, Assessment{High, "deny-command"}, "nonexistent-command"); !errors.Is(e, ErrBlocked) {
		t.Fatal(e)
	}
	if _, e = c.FileOpen(ctx, Assessment{High, "deny-file"}, "secret-file"); !errors.Is(e, ErrBlocked) {
		t.Fatal(e)
	}
	for len(c.queue) > 0 {
		p := <-c.queue
		if strings.Contains(string(p.body), "SELECT") || strings.Contains(string(p.body), "sensitive-argument") || strings.Contains(string(p.body), "secret-file") {
			t.Fatal("sensitive event", string(p.body))
		}
	}
	c.cfg.Mode = Observe
	c.SQLExec(ctx, db, Assessment{High, "observe"}, "SELECT ?", "secret")
	if db.execs != 1 {
		t.Fatal("observe blocked")
	}
	c.cfg.Mode = Block
	mirror, _ := WithRequest(ctx, Metadata{TraceID: "mirror", Mirror: true})
	c.SQLQuery(mirror, db, Assessment{High, "mirror"}, "SELECT ?")
	if db.queries != 1 {
		t.Fatal("mirror blocked")
	}
	c.cfg.AllowRemoteBlock = true
	if c.canBlock() {
		t.Fatal("ungranted remote block")
	}
	c.grantUntil.Store(time.Now().Add(time.Second).UnixNano())
	if !c.canBlock() {
		t.Fatal("fresh grant ignored")
	}
	c.grantUntil.Store(time.Now().Add(-time.Second).UnixNano())
	if c.canBlock() {
		t.Fatal("stale grant active")
	}
}
func TestTrustedGatewayContext(t *testing.T) {
	r := httptest.NewRequest("GET", "http://app/", nil)
	r.RemoteAddr = "192.0.2.9:1234"
	r.Header.Set("X-Trace-ID", "forged")
	r.Header.Set("X-FBIWAF-Client-IP", "1.2.3.4")
	m := metadata(FromHTTPRequest(r, nil))
	if m.TraceID == "forged" || m.ClientIP != "192.0.2.9" {
		t.Fatal(m)
	}
	trusted := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	m = metadata(FromHTTPRequest(r, trusted))
	if m.TraceID != "forged" || m.ClientIP != "1.2.3.4" {
		t.Fatal(m)
	}
	r.Header.Del("X-FBIWAF-Client-IP")
	m = metadata(FromHTTPRequest(r, trusted))
	if m.ClientIP != "" {
		t.Fatal("gateway used as attacker", m)
	}
	if _, e := WithRequest(context.Background(), Metadata{TraceID: "bad\r\n"}); e == nil {
		t.Fatal("trace header injection accepted")
	}
}
func TestWatcherConfigurationLimits(t *testing.T) {
	for _, c := range []WatchConfig{{}, {Roots: []string{"relative"}}, {Roots: []string{"/"}}, {Roots: []string{t.TempDir()}, MaxFiles: 10001}, {Roots: []string{t.TempDir()}, MaxFileBytes: 17 << 20}, {Roots: []string{t.TempDir()}, MaxEntries: 50001}} {
		if w, e := NewWatcher(c); e == nil {
			w.Close()
			t.Fatal("unsafe config accepted")
		}
	}
}
