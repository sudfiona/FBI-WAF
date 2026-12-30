package rules

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"fbiwaf/internal/tx"
)

func TestRequestProtocolAndSchemeAreIndependent(t *testing.T) {
	for _, protocol := range []string{"HTTP/1.0", "HTTP/1.1", "HTTP/2.0"} {
		for _, secure := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/tls_%t", protocol, secure), func(t *testing.T) {
				// HTTP/2 framing is exercised by the gateway integration test. Here
				// use net/http's handler representation, not a fabricated h2 wire.
				var request *http.Request
				if protocol == "HTTP/2.0" {
					var err error
					request, err = http.NewRequest("GET", "http://protocol.test/check", nil)
					if err != nil {
						t.Fatal(err)
					}
					request.Proto, request.ProtoMajor, request.ProtoMinor = protocol, 2, 0
					request.RequestURI = "/check"
				} else {
					var err error
					request, err = http.ReadRequest(bufio.NewReader(strings.NewReader("GET /check " + protocol + "\r\nHost: protocol.test\r\n\r\n")))
					if err != nil {
						t.Fatal(err)
					}
				}
				if request.Body != nil {
					defer request.Body.Close()
				}
				scheme := "http"
				if secure {
					request.TLS = &tls.ConnectionState{}
					scheme = "https"
				}
				transaction := tx.New()
				if err := transaction.Populate(request, "protocol", "", nil, 1024); err != nil {
					t.Fatal(err)
				}
				engine := New(Options{})
				for variable, want := range map[string]string{
					"REQUEST_PROTOCOL": protocol,
					"REQUEST_SCHEME":   scheme,
					"REQUEST_LINE":     "GET /check " + protocol,
				} {
					if got := engine.getVar(transaction, VarSpec{Name: variable}); !reflect.DeepEqual(got, []string{want}) {
						t.Errorf("%s=%q want=%q", variable, got, want)
					}
				}
				engine.Load(map[string]string{"protocol.conf": fmt.Sprintf(`SecRule REQUEST_PROTOCOL "@streq %s" "id:protocol-fixture,phase:1,deny,status:403,t:none"`, protocol)})
				if errs := engine.Stats().Errors; len(errs) != 0 {
					t.Fatal(errs)
				}
				engine.Evaluate(transaction, 1)
				findings := transaction.Findings()
				if transaction.Action != "deny" || transaction.Status != http.StatusForbidden || len(findings) != 1 {
					t.Fatal("protocol rule failed to block expected request")
				}
				if findings[0].Variable != "REQUEST_PROTOCOL" || findings[0].Evidence != protocol {
					t.Fatalf("protocol evidence=%+v", findings[0])
				}
			})
		}
	}
}
