package rules

import (
	"bufio"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"fbiwaf/internal/tx"
)

func TestRequestCookiesInspectsSecondValue(t *testing.T) {
	engine := New(Options{})
	engine.Load(map[string]string{
		"cookies.conf": `SecRule REQUEST_COOKIES:session "@streq blocked-value" "id:cookie-second,phase:1,deny,status:403,t:none"`,
	})
	if errors := engine.Stats().Errors; len(errors) != 0 {
		t.Fatalf("load cookie rule: %v", errors)
	}

	for _, headers := range [][]string{
		{"session=safe; session=blocked-value"},
		{"session=safe", "SESSION=blocked-value"},
	} {
		t.Run(strings.Join(headers, "/"), func(t *testing.T) {
			transaction := populateCookieRequest(t, headers)
			engine.Evaluate(transaction, 1)
			if transaction.Action != "deny" || transaction.Status != http.StatusForbidden {
				t.Fatalf("second cookie escaped inspection: action=%q status=%d findings=%+v", transaction.Action, transaction.Status, transaction.Findings())
			}
			findings := transaction.Findings()
			if len(findings) != 1 || findings[0].RuleID != "cookie-second" || findings[0].Variable != "REQUEST_COOKIES:session" || findings[0].Evidence != "blocked-value" {
				t.Fatalf("wrong cookie match evidence: %+v", findings)
			}
		})
	}
}

func TestRequestCookiesParsedValues(t *testing.T) {
	for _, tc := range []struct {
		name    string
		headers []string
		param   string
		named   []string
		all     []string
		names   []string
	}{
		{
			name: "quoted spaces and comma", headers: []string{`session="red blue,green"; other=safe`}, param: "session",
			named: []string{"red blue,green"}, all: []string{"red blue,green", "safe"}, names: []string{"session", "other"},
		},
		{
			name: "bare spaces and comma", headers: []string{`session=red blue,green; other=safe`}, param: "session",
			named: []string{"red blue,green"}, all: []string{"red blue,green", "safe"}, names: []string{"session", "other"},
		},
		{
			name: "duplicates preserve order and empty values", headers: []string{`session=first; other=safe; SESSION=; session=third; session=first`}, param: "sEsSiOn",
			named: []string{"first", "", "third", "first"}, all: []string{"first", "safe", "", "third", "first"}, names: []string{"session", "other", "SESSION", "session", "session"},
		},
		{
			name: "multiple headers", headers: []string{`session=first; other=middle`, `SESSION="second value"; session=third`}, param: "session",
			named: []string{"first", "second value", "third"}, all: []string{"first", "middle", "second value", "third"}, names: []string{"session", "other", "SESSION", "session"},
		},
		{
			name: "invalid cookie values are discarded", headers: []string{`session=bad\value; session="unterminated; bad name=x; session=valid`}, param: "session",
			named: []string{"valid"}, all: []string{"valid"}, names: []string{"session"},
		},
		{
			name: "all named values invalid", headers: []string{`session=bad\value; other=safe`}, param: "session",
			all: []string{"safe"}, names: []string{"other"},
		},
		{
			name: "empty quoted bare and valueless cookies", headers: []string{`session=""; session=; session`}, param: "session",
			named: []string{"", "", ""}, all: []string{"", "", ""}, names: []string{"session", "session", "session"},
		},
		{
			name: "missing cookie does not read query or body", headers: []string{`other=safe`}, param: "session",
			all: []string{"safe"}, names: []string{"other"},
		},
		{
			name: "cookie values are not URL decoded", headers: []string{`session=%22red%20blue%22+green`}, param: "session",
			named: []string{"%22red%20blue%22+green"}, all: []string{"%22red%20blue%22+green"}, names: []string{"session"},
		},
		{name: "no cookies", param: "session"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			transaction := populateCookieRequest(t, tc.headers)
			engine := New(Options{})
			for _, variable := range []string{"REQUEST_COOKIES", "ARGS_COOKIES", "ARGS_COOKIE"} {
				if got := engine.getVar(transaction, VarSpec{Name: variable, Param: tc.param}); !reflect.DeepEqual(got, tc.named) {
					t.Errorf("%s:%s = %q, want %q", variable, tc.param, got, tc.named)
				}
				if got := engine.getVar(transaction, VarSpec{Name: variable}); !reflect.DeepEqual(got, tc.all) {
					t.Errorf("%s = %q, want %q", variable, got, tc.all)
				}
			}
			if got := engine.getVar(transaction, VarSpec{Name: "REQUEST_COOKIES_NAMES"}); !reflect.DeepEqual(got, tc.names) {
				t.Errorf("REQUEST_COOKIES_NAMES = %q, want %q", got, tc.names)
			}
		})
	}
}

func populateCookieRequest(t *testing.T, headers []string) *tx.Transaction {
	t.Helper()
	// Parse a wire-format request so repeated Cookie headers reach Populate just
	// as they do on the HTTP server; query/body names must not enter this variable.
	wire := "POST /?session=query-value HTTP/1.1\r\nHost: cookie.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 18\r\n"
	for _, value := range headers {
		wire += "Cookie: " + value + "\r\n"
	}
	wire += "\r\nsession=body-value"
	request, err := http.ReadRequest(bufio.NewReader(strings.NewReader(wire)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = request.Body.Close() })
	transaction := tx.New()
	if err := transaction.Populate(request, "cookie-test", "", nil, 1024); err != nil {
		t.Fatal(err)
	}
	return transaction
}
