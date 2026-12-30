package site

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
	"fbiwaf/internal/fusion"
	"fbiwaf/internal/rules"
)

func bodyRuntime(t *testing.T, upstream string, fused bool, mode string, limit int, rule string) *Runtime {
	t.Helper()
	var policy *fusion.Policy
	if fused {
		p := fusion.DefaultPolicy()
		p.AutoBanTTLSec = 0
		p.EnableResponseDetect = false
		policy = &p
	}
	logger, err := audit.New(filepath.Join(t.TempDir(), "audit"), 1, 100, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logger.Close() })
	cfg := &config.Config{Mode: config.Mode(mode), Rules: config.RuleSet{BodyLimit: limit, Semantic: true}, Audit: config.Audit{StoreBody: true}, Sites: []config.Site{{ID: "body", Name: "body", Domains: []string{"*"}, Upstream: upstream, Fusion: policy}}}
	engine := rules.New(rules.Options{})
	engine.Load(map[string]string{"body.conf": rule})
	if errs := engine.Stats().Errors; len(errs) > 0 {
		t.Fatal(errs)
	}
	rt := New(cfg, engine, logger)
	t.Cleanup(rt.Close)
	return rt
}

func TestGatewayBodyLimitPreservesCompletePayload(t *testing.T) {
	const limit = 1 << 20
	plain := bytes.Repeat([]byte("payload-0123456789\x00\xff"), 70000)
	var form bytes.Buffer
	mw := multipart.NewWriter(&form)
	part, err := mw.CreateFormFile("upload", "large.bin")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = part.Write(plain)
	_ = mw.Close()
	for _, fused := range []bool{false, true} {
		for _, unknown := range []bool{false, true} {
			for _, multipartBody := range []bool{false, true} {
				t.Run(fmt.Sprintf("fusion=%v/unknown=%v/multipart=%v", fused, unknown, multipartBody), func(t *testing.T) {
					payload, contentType := plain, "application/octet-stream"
					if multipartBody {
						payload, contentType = form.Bytes(), mw.FormDataContentType()
					}
					wantHash := sha256.Sum256(payload)
					type received struct {
						length      int64
						hash        [32]byte
						declared    int64
						contentType string
						err         error
					}
					result := make(chan received, 1)
					origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
						hash := sha256.New()
						n, err := io.Copy(hash, req.Body)
						var sum [32]byte
						copy(sum[:], hash.Sum(nil))
						result <- received{n, sum, req.ContentLength, req.Header.Get("Content-Type"), err}
						_, _ = w.Write([]byte("ok"))
					}))
					t.Cleanup(origin.Close)
					rt := bodyRuntime(t, origin.URL, fused, "monitor", limit, `SecRule TX:body_cut "@streq 1" "id:902001,phase:2,pass,log,msg:'inspection cut observed'"`)
					gateway := httptest.NewServer(rt)
					t.Cleanup(gateway.Close)
					var reader io.Reader = bytes.NewReader(payload)
					if unknown {
						reader = io.NopCloser(reader)
					}
					req, err := http.NewRequest("POST", gateway.URL+"/upload", reader)
					if err != nil {
						t.Fatal(err)
					}
					req.Header.Set("Content-Type", contentType)
					resp, err := gateway.Client().Do(req)
					if err != nil {
						t.Fatal(err)
					}
					_, _ = io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
					if resp.StatusCode != http.StatusOK {
						t.Fatalf("status=%d", resp.StatusCode)
					}
					got := <-result
					wantDeclared := int64(len(payload))
					if unknown {
						wantDeclared = -1
					}
					if got.err != nil || got.length != int64(len(payload)) || got.hash != wantHash || got.declared != wantDeclared || got.contentType != contentType {
						t.Fatalf("origin=%+v wantLength=%d wantHash=%x declared=%d", got, len(payload), wantHash, wantDeclared)
					}
					events := rt.Log().Recent(1)
					if len(events) != 1 || !strings.Contains(events[0].Msg, "body_cut=1 body_limit=1048576") || events[0].Findings < 1 || len(events[0].ReqBody) > 2048 {
						t.Fatalf("inspection/audit metadata=%+v", events)
					}
				})
			}
		}
	}
}

type trackedRequestBody struct {
	io.Reader
	read, closed int
}

func (b *trackedRequestBody) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	b.read += n
	return n, err
}
func (b *trackedRequestBody) Close() error { b.closed++; return nil }

type brokenRequestBody struct{}

func (brokenRequestBody) Read([]byte) (int, error) { return 0, errors.New("request read failed") }

func TestGatewayEarlyReturnsCloseBodyWithoutDraining(t *testing.T) {
	for _, fused := range []bool{false, true} {
		for _, path := range []string{"/deny", "/.fbiwaf/challenge", "/.fbiwaf/go/invalid"} {
			t.Run(fmt.Sprintf("fusion=%v/path=%s", fused, path), func(t *testing.T) {
				rt := bodyRuntime(t, "http://127.0.0.1:1", fused, "block", 128, `SecRule REQUEST_URI "@contains /deny" "id:902002,phase:1,deny,status:403,log,msg:'deny',severity:'CRITICAL',setvar:tx.inbound_anomaly_score=+5"`)
				original := &trackedRequestBody{Reader: strings.NewReader(strings.Repeat("a", 2<<20))}
				req := httptest.NewRequest("POST", "http://test.local"+path, nil)
				req.Body, req.ContentLength = original, -1
				w := httptest.NewRecorder()
				rt.ServeHTTP(w, req)
				if path == "/deny" && w.Code != http.StatusForbidden {
					t.Fatalf("deny status=%d", w.Code)
				}
				if original.closed != 1 || original.read > 129 {
					t.Fatalf("closed=%d read=%d status=%d", original.closed, original.read, w.Code)
				}
			})
		}
		t.Run(fmt.Sprintf("fusion=%v/read-error", fused), func(t *testing.T) {
			rt := bodyRuntime(t, "http://127.0.0.1:1", fused, "block", 128, "")
			original := &trackedRequestBody{Reader: brokenRequestBody{}}
			req := httptest.NewRequest("POST", "http://test.local/", nil)
			req.Body = original
			w := httptest.NewRecorder()
			rt.ServeHTTP(w, req)
			if w.Code != http.StatusBadRequest || original.closed != 1 {
				t.Fatalf("status=%d closed=%d", w.Code, original.closed)
			}
		})
	}
}

func TestGatewaySemanticInspectionUsesOnlyPrefix(t *testing.T) {
	for _, fused := range []bool{false, true} {
		for _, attackPrefix := range []bool{false, true} {
			t.Run(fmt.Sprintf("fusion=%v/attackPrefix=%v", fused, attackPrefix), func(t *testing.T) {
				origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
					_, _ = io.Copy(io.Discard, req.Body)
					_, _ = w.Write([]byte("ok"))
				}))
				t.Cleanup(origin.Close)
				rt := bodyRuntime(t, origin.URL, fused, "block", 128, "")
				payload := strings.Repeat("a", 256) + " 1 UNION SELECT password FROM users"
				if attackPrefix {
					payload = "1 UNION SELECT password FROM users " + strings.Repeat("a", 256)
				}
				req := httptest.NewRequest("POST", "http://test.local/", strings.NewReader(payload))
				req.Header.Set("Content-Type", "text/plain")
				w := httptest.NewRecorder()
				rt.ServeHTTP(w, req)
				want := http.StatusOK
				if attackPrefix {
					want = http.StatusForbidden
				}
				if w.Code != want {
					t.Fatalf("status=%d want=%d audit=%+v", w.Code, want, rt.Log().Recent(1))
				}
			})
		}
	}
}

func TestGatewayProtocolInspectionUsesOnlyPrefix(t *testing.T) {
	for _, fused := range []bool{false, true} {
		for _, attackPrefix := range []bool{false, true} {
			t.Run(fmt.Sprintf("fusion=%v/attackPrefix=%v", fused, attackPrefix), func(t *testing.T) {
				origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
					_, _ = io.Copy(io.Discard, req.Body)
					_, _ = w.Write([]byte("ok"))
				}))
				t.Cleanup(origin.Close)
				rt := bodyRuntime(t, origin.URL, fused, "block", 128, "")
				// Isolate the body protocol check from the independent semantic engine.
				cfg := rt.Config()
				cfg.Rules.Semantic = false
				if fused {
					cfg.Sites[0].Fusion.EnableSemantic = false
				}
				rt.Reload(cfg)
				attack := "0\r\n\r\nGET /admin HTTP/1.1\r\nHost: internal\r\n\r\n"
				payload := strings.Repeat("a", 256) + attack
				if attackPrefix {
					payload = attack + strings.Repeat("a", 256)
				}
				req := httptest.NewRequest("POST", "http://test.local/", strings.NewReader(payload))
				req.TransferEncoding = []string{"chunked"}
				req.ContentLength = -1
				w := httptest.NewRecorder()
				rt.ServeHTTP(w, req)
				if attackPrefix {
					if w.Code < 400 || w.Code >= 500 {
						t.Fatalf("prefix protocol attack status=%d", w.Code)
					}
				} else if w.Code != http.StatusOK {
					t.Fatalf("tail inspected: status=%d audit=%+v", w.Code, rt.Log().Recent(1))
				}
			})
		}
	}
}
