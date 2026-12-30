package site

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
	"fbiwaf/internal/fusion"
	"fbiwaf/internal/rules"
)

func TestGatewayRequestProtocolAndScheme(t *testing.T) {
	for _, transport := range []struct {
		name, protocol, scheme string
		tls, http2             bool
	}{
		{"http1", "HTTP/1.1", "http", false, false},
		{"https1", "HTTP/1.1", "https", true, false},
		{"https2", "HTTP/2.0", "https", true, true},
	} {
		otherProtocol, otherScheme := "HTTP/2.0", "https"
		if transport.http2 {
			otherProtocol = "HTTP/1.1"
		}
		if transport.tls {
			otherScheme = "http"
		}
		for _, fused := range []bool{false, true} {
			for _, tc := range []struct {
				name, variable, value string
				block                 bool
			}{
				{"protocol_exact", "REQUEST_PROTOCOL", transport.protocol, true},
				{"protocol_other_version", "REQUEST_PROTOCOL", otherProtocol, false},
				{"protocol_is_not_http_scheme", "REQUEST_PROTOCOL", "http", false},
				{"protocol_is_not_https_scheme", "REQUEST_PROTOCOL", "https", false},
				{"scheme_exact", "REQUEST_SCHEME", transport.scheme, true},
				{"scheme_other", "REQUEST_SCHEME", otherScheme, false},
				{"scheme_is_not_protocol", "REQUEST_SCHEME", transport.protocol, false},
			} {
				t.Run(fmt.Sprintf("%s/fusion_%t/%s", transport.name, fused, tc.name), func(t *testing.T) {
					var originCalls atomic.Int32
					origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
						originCalls.Add(1)
						_, _ = io.WriteString(w, "protocol-origin-ok")
					}))
					t.Cleanup(origin.Close)
					logger, err := audit.New(t.TempDir(), 1, 100, false)
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { _ = logger.Close() })
					engine := rules.New(rules.Options{})
					engine.Load(map[string]string{"protocol.conf": fmt.Sprintf(`SecRule %s "@streq %s" "id:918030,phase:1,deny,status:403,log,msg:'protocol fixture',severity:'CRITICAL',setvar:tx.inbound_anomaly_score=+5"`, tc.variable, tc.value)})
					if errs := engine.Stats().Errors; len(errs) != 0 {
						t.Fatal(errs)
					}
					var policy *fusion.Policy
					if fused {
						p := fusion.DefaultPolicy()
						p.EnableSemantic = false
						p.AutoBanTTLSec = 0
						policy = &p
					}
					rt := New(&config.Config{Mode: "block", Sites: []config.Site{{ID: "protocol", Domains: []string{"*"}, Upstream: origin.URL, Fusion: policy}}}, engine, logger)
					t.Cleanup(rt.Close)
					type observation struct {
						protocol, alpn string
						tls            bool
					}
					observed := make(chan observation, 1)
					gateway := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
						o := observation{protocol: req.Proto, tls: req.TLS != nil}
						if req.TLS != nil {
							o.alpn = req.TLS.NegotiatedProtocol
						}
						observed <- o
						rt.ServeHTTP(w, req)
					}))
					gateway.EnableHTTP2 = transport.http2
					if transport.tls {
						gateway.StartTLS()
					} else {
						gateway.Start()
					}
					t.Cleanup(gateway.Close)
					client := gateway.Client()
					client.Timeout = 5 * time.Second
					resp, err := client.Get(gateway.URL + "/inspect")
					if err != nil {
						t.Fatal(err)
					}
					body, readErr := io.ReadAll(resp.Body)
					_ = resp.Body.Close()
					// Close waits for the handler, including its final audit write.
					gateway.Close()
					if readErr != nil {
						t.Fatal(readErr)
					}
					o := <-observed
					if o.protocol != transport.protocol || o.tls != transport.tls || resp.Proto != transport.protocol {
						t.Fatalf("wrong real transport: inbound=%+v response=%s want=%+v", o, resp.Proto, transport)
					}
					if transport.http2 && (o.alpn != "h2" || resp.TLS == nil || resp.TLS.NegotiatedProtocol != "h2") {
						t.Fatalf("HTTP/2 was not negotiated: inbound=%+v response_tls=%+v", o, resp.TLS)
					}
					wantStatus, wantCalls := http.StatusOK, int32(1)
					if tc.block {
						wantStatus, wantCalls = http.StatusForbidden, 0
					}
					if resp.StatusCode != wantStatus || originCalls.Load() != wantCalls {
						t.Errorf("%s @streq %s: status=%d want=%d origin_calls=%d want=%d", tc.variable, tc.value, resp.StatusCode, wantStatus, originCalls.Load(), wantCalls)
					}
					events := logger.Recent(2)
					if len(events) != 1 {
						t.Fatalf("expected one completed request audit, got %+v", events)
					}
					if tc.block {
						if events[0].RuleID != "918030" || events[0].Findings != 1 || events[0].ScoreOnly {
							t.Errorf("block lost actual protocol rule identity: %+v", events[0])
						}
					} else {
						if string(body) != "protocol-origin-ok" || events[0].RuleID != "" || events[0].Findings != 0 || events[0].Score != 0 {
							t.Errorf("nonmatching rule changed request: origin_body_preserved=%t audit=%+v", string(body) == "protocol-origin-ok", events[0])
						}
						if alerts := rt.Fusion().Alerts(); len(alerts) != 0 {
							t.Errorf("nonmatching rule generated alerts: %+v", alerts)
						}
					}
					if bans := rt.Fusion().Bans(); len(bans) != 0 {
						t.Errorf("isolated protocol request created bans: %+v", bans)
					}
				})
			}
		}
	}
}
