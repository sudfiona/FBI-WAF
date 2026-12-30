// Package nativee2e exercises real native subprocesses against loopback fixtures.
package nativee2e

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"fbiwaf/internal/admin"
	"fbiwaf/internal/audit"
	"fbiwaf/internal/cc"
	"fbiwaf/internal/config"
	"fbiwaf/internal/fusion"
	"fbiwaf/internal/rules"
	"fbiwaf/pkg/probe"
)

type runtimeFixture struct {
	cfg    *config.Config
	center *fusion.Center
}

func (r *runtimeFixture) Reload(c *config.Config)           { r.cfg = c }
func (r *runtimeFixture) Config() *config.Config            { return r.cfg }
func (r *runtimeFixture) Fusion() *fusion.Center            { return r.center }
func (*runtimeFixture) Engine() *rules.Engine               { return nil }
func (*runtimeFixture) Log() *audit.Logger                  { return nil }
func (*runtimeFixture) CCStats() (int64, int64, int64, int) { return 0, 0, 0, 0 }
func (*runtimeFixture) BanIP(string, int) error             { return nil }
func (*runtimeFixture) CCBans() []cc.BanInfo                { return nil }
func (*runtimeFixture) Unban(string) bool                   { return false }

func pki(t *testing.T) (probe.Config, *tls.Config) {
	t.Helper()
	dir := t.TempDir()
	now := time.Now()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "native E2E ephemeral CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	issue := func(serial int64, client bool) (tls.Certificate, []byte, []byte) {
		k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
		if client {
			u, _ := url.Parse("spiffe://fbiwaf/site/native-site/probe/native-probe")
			leaf.URIs = []*url.URL{u}
			leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		} else {
			leaf.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
			leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		}
		d, e := x509.CreateCertificate(rand.Reader, leaf, ca, &k.PublicKey, key)
		if e != nil {
			t.Fatal(e)
		}
		kd, e := x509.MarshalECPrivateKey(k)
		if e != nil {
			t.Fatal(e)
		}
		cp, kp := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd})
		pair, e := tls.X509KeyPair(cp, kp)
		if e != nil {
			t.Fatal(e)
		}
		return pair, cp, kp
	}
	server, _, _ := issue(2, false)
	_, cp, kp := issue(3, true)
	cfg := probe.Config{SiteID: "native-site", ProbeID: "native-probe", CertFile: filepath.Join(dir, "cert.pem"), KeyFile: filepath.Join(dir, "key.pem"), CAFile: filepath.Join(dir, "ca.pem"), SpoolDir: filepath.Join(dir, "reporter"), Timeout: time.Second, HeartbeatInterval: time.Second}
	for path, data := range map[string][]byte{cfg.CertFile: cp, cfg.KeyFile: kp, cfg.CAFile: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})} {
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return cfg, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{server}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
}
func eventually(t *testing.T, description string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if f() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal(description)
}
func files(t *testing.T, dir string) []string {
	t.Helper()
	f, e := filepath.Glob(filepath.Join(dir, "*.json"))
	if e != nil {
		t.Fatal(e)
	}
	return f
}
func command(t *testing.T, bin string, args []string, env []string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("native process %s: %v\n%s", bin, err, out)
	}
}

func TestNativeRelayAdminMTLS(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", "..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"php", "java"} {
		t.Run(lang, func(t *testing.T) {
			bin := os.Getenv("FBIWAF_E2E_" + strings.ToUpper(lang))
			if bin == "" {
				t.Skip("set FBIWAF_E2E_" + strings.ToUpper(lang) + " to execute the real runtime")
			}
			var args []string
			if lang == "java" {
				javac := os.Getenv("FBIWAF_E2E_JAVAC")
				if javac == "" {
					t.Fatal("FBIWAF_E2E_JAVAC required")
				}
				classes := t.TempDir()
				command(t, javac, []string{"-d", classes, filepath.Join(root, "probes", "java", "FbiwafProbe.java"), filepath.Join(root, "probes", "java", "NativeE2E.java")}, nil)
				args = []string{"-cp", classes, "NativeE2E"}
			} else {
				args = []string{"-d", "extension_dir=" + filepath.Join(filepath.Dir(bin), "ext"), "-d", "extension=curl", filepath.Join(root, "probes", "php", "native_e2e.php")}
			}
			pc, tc := pki(t)
			pc.Runtime = lang
			cfg := config.Default()
			cfg.Admin.AllowPlain = true
			cfg.Sites = []config.Site{{ID: "native-site", Name: "native", Mode: config.ModeBlock}}
			center := fusion.NewCenter(fusion.Options{})
			defer center.Close()
			rt := &runtimeFixture{cfg, center}
			a := admin.New(rt, cfg, filepath.Join(t.TempDir(), "config.json"))
			defer a.Close()
			handler := a.Handler()
			var allow atomic.Bool
			var attempts atomic.Int64
			var mu sync.Mutex
			var received []probe.Event
			remote := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
					t.Error("unverified TLS peer")
					http.Error(w, "TLS", http.StatusUnauthorized)
					return
				}
				if r.URL.Path == "/api/v1/rasp/events" {
					attempts.Add(1)
					if !allow.Load() {
						w.Header().Set("Retry-After", "1")
						http.Error(w, "fixture unavailable", http.StatusServiceUnavailable)
						return
					}
					b, e := io.ReadAll(r.Body)
					if e != nil {
						t.Error(e)
					}
					var event probe.Event
					if e = json.Unmarshal(b, &event); e != nil {
						t.Error(e)
					}
					mu.Lock()
					received = append(received, event)
					mu.Unlock()
					r.Body = io.NopCloser(bytes.NewReader(b))
				}
				handler.ServeHTTP(w, r)
			}))
			remote.TLS = tc
			remote.StartTLS()
			defer remote.Close()
			pc.Endpoint = remote.URL
			reporter, e := probe.New(pc)
			if e != nil {
				t.Fatal(e)
			}
			defer func() {
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				if e := reporter.Close(ctx); e != nil {
					t.Error(e)
				}
			}()
			token := strings.Repeat("native-e2e-", 4)
			relay := httptest.NewServer(reporter.RuntimeRelay(token))
			defer relay.Close()
			spool := filepath.Join(t.TempDir(), "native")
			if e := os.Mkdir(spool, 0700); e != nil {
				t.Fatal(e)
			}
			output := filepath.Join(t.TempDir(), "operation.txt")
			env := func(tok, emit string) []string {
				return []string{"FBIWAF_TEST_SPOOL=" + spool, "FBIWAF_TEST_OUTPUT=" + output, "FBIWAF_TEST_RELAY=" + relay.URL, "FBIWAF_TEST_TOKEN=" + tok, "FBIWAF_TEST_EMIT=" + emit}
			}
			command(t, bin, args, env(strings.Repeat("wrong", 10), "1"))
			if data, e := os.ReadFile(output); e != nil || string(data) != "native-fixture" {
				t.Fatalf("real wrapper operation failed: %q %v", data, e)
			}
			if len(files(t, spool)) != 1 || reporter.Stats().Pending != 0 {
				t.Fatal("unauthorized relay must retain native event and not enqueue")
			}
			command(t, bin, args, env(token, "0"))
			if len(files(t, spool)) != 0 {
				t.Fatal("native event not cleared after durable relay ACK")
			}
			eventually(t, "reporter did not reach failed mTLS report", func() bool { return attempts.Load() > 0 && reporter.Stats().Failed > 0 })
			if reporter.Stats().Pending != 1 || len(files(t, pc.SpoolDir)) != 1 {
				t.Fatalf("failed remote report lost durable event: %+v", reporter.Stats())
			}
			allow.Store(true)
			eventually(t, "real admin ACK did not clear reporter spool", func() bool { return reporter.Stats().Delivered == 1 && reporter.Stats().Pending == 0 })
			if len(files(t, pc.SpoolDir)) != 0 {
				t.Fatal("ACKed disk entry retained")
			}
			mu.Lock()
			got := received[0]
			mu.Unlock()
			if got.SiteID != "native-site" || got.ProbeID != "native-probe" || got.Runtime != lang || got.AppPID == "" || got.HookType != "file_write" || got.Path != output || got.ClientIP != "" || !got.IsMirrorTraffic || got.ActionBlocked {
				t.Fatalf("unsafe or wrong event: %+v", got)
			}
			t.Logf("%s real PID=%s event=%s: native 401 retention -> durable relay ACK -> mTLS 503 retention -> real admin ACK cleanup", lang, got.AppPID, got.EventID)
			// Independently exercise the public relay security boundary.
			post := func(path, tok, body string) int {
				req, _ := http.NewRequest("POST", relay.URL+path, strings.NewReader(body))
				req.Header.Set("Authorization", "Bearer "+tok)
				resp, e := http.DefaultClient.Do(req)
				if e != nil {
					t.Fatal(e)
				}
				defer resp.Body.Close()
				io.Copy(io.Discard, resp.Body)
				return resp.StatusCode
			}
			if post("/event", token, `{"unknown":true}`) != 400 || post("/other", token, `{}`) != 404 || post("/event?route=hips", token, `{}`) != 404 || post("/event", strings.Repeat("wrong", 10), `{}`) != 401 {
				t.Fatal("relay boundary accepted unknown field/token/route")
			}
			body := `{"event_id":"forged-identity","trace_id":"forged-trace","probe_id":"other","site_id":"other","runtime":"java","client_ip":"203.0.113.9","risk_level":2,"hook_type":"file_write","is_mirror_traffic":false,"action_blocked":true}`
			if post("/event", token, body) != 200 {
				t.Fatal("sanitized event not accepted")
			}
			eventually(t, "sanitized event not ACKed", func() bool { return reporter.Stats().Delivered == 2 })
			mu.Lock()
			last := received[len(received)-1]
			mu.Unlock()
			if last.SiteID != "native-site" || last.ProbeID != "native-probe" || last.ClientIP != "" || last.ActionBlocked || !last.IsMirrorTraffic {
				t.Fatalf("forged attribution survived: %+v", last)
			}
		})
	}
}
