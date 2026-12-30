package site

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
	"fbiwaf/internal/fusion"
	"fbiwaf/internal/rules"
)

func TestURLValidationCaptureGateway(t *testing.T) {
	// ModSecurity 98f35453fc7e555bf7e2a1ed663e4b908bbada55 validate_url_encoding.cc
	// evaluates a boolean and never publishes capture groups.
	requests, blocked := 0, 0
	defer func() {
		t.Logf("URL validation capture gateway: fixtures=6 modes=2 requests=%d actual_403=%d", requests, blocked)
	}()
	for _, f := range []struct {
		name, input, op, transform, target string
		missing, direct, hit               bool
	}{
		{"invalid_pair", "%GG", "@validateUrlEncoding", "", "%GG", false, false, true},
		{"truncated_escape", "%", "@validateUrlEncoding", "", "%", false, false, true},
		{"valid_negation", "plain%20text", "!@validateUrlEncoding", "", "plain%20text", false, false, true},
		{"missing_negation", "%GG", "!@validateUrlEncoding", "", "%GG", true, false, false},
		{"binary_transformed", "00ff254747", "@validateUrlEncoding", ",t:hexDecode", "00ff254747", false, false, true},
		{"direct_invalid_guard", "%GG", "@validateUrlEncoding", "", "%GG", false, true, true},
	} {
		for _, fused := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/fusion_%t", f.name, fused), func(t *testing.T) {
				var calls atomic.Int32
				origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					b, _ := io.ReadAll(r.Body)
					_, _ = io.WriteString(w, r.RequestURI+"\n"+string(b))
				}))
				defer origin.Close()
				logger, err := audit.New(t.TempDir(), 1, 100, false)
				if err != nil {
					t.Fatal(err)
				}
				defer logger.Close()
				action := "pass,noscore,capture"
				if f.direct {
					action = "deny,status:403"
				}
				body := fmt.Sprintf(`SecRule ARGS:token "%s" "id:918280,phase:2,t:none%s,%s,severity:'CRITICAL'"`, f.op, f.transform, action)
				if !f.direct {
					transform := ""
					if f.transform != "" {
						transform = ",t:hexEncode"
					}
					body += fmt.Sprintf("\n"+`SecRule TX:0 "@streq %s" "id:918281,phase:2,t:none%s,deny,status:403,severity:'CRITICAL'"`, f.target, transform)
				}
				engine := rules.New(rules.Options{})
				engine.Load(map[string]string{"url-validation.conf": body})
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
				rt := New(&config.Config{Mode: "block", Sites: []config.Site{{ID: "url-validation", Domains: []string{"*"}, Upstream: origin.URL, Fusion: policy}}}, engine, logger)
				defer rt.Close()
				gateway := httptest.NewServer(rt)
				defer gateway.Close()
				type expectation struct {
					block    bool
					findings int
				}
				expected := map[string]expectation{}
				for _, form := range []bool{false, true} {
					for i := 0; i < 3; i++ {
						token := "other=" + url.QueryEscape(f.input)
						if i == 1 && !f.missing {
							token += "&token=" + url.QueryEscape(f.input)
						}
						uri := fmt.Sprintf("/url-validation//wire/%%2e/%t/%d?keep=%%2f+%%20", form, i)
						method, wireBody := "GET", ""
						if form {
							method = "POST"
							wireBody = token + "&keep=%2f+%20"
						} else {
							uri += "&" + token
						}
						hit := i == 1 && f.hit
						block := hit && f.direct
						findings := 0
						if hit {
							findings = 1
						}
						expected[uri] = expectation{block, findings}
						req, err := http.NewRequest(method, gateway.URL+uri, strings.NewReader(wireBody))
						if err != nil {
							t.Fatal(err)
						}
						if form {
							req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
						}
						before := calls.Load()
						requests++
						resp, err := gateway.Client().Do(req)
						if err != nil {
							t.Fatal(err)
						}
						got, err := io.ReadAll(resp.Body)
						resp.Body.Close()
						if err != nil {
							t.Fatal(err)
						}
						wantStatus, wantCalls := 200, before+1
						if block {
							wantStatus, wantCalls = 403, before
						}
						if resp.StatusCode == 403 {
							blocked++
						}
						if resp.StatusCode != wantStatus || calls.Load() != wantCalls {
							t.Errorf("form=%t transaction=%d status=%d want=%d origin=%d want=%d", form, i, resp.StatusCode, wantStatus, calls.Load(), wantCalls)
						}
						if !block && resp.StatusCode == 200 && string(got) != uri+"\n"+wireBody {
							t.Errorf("forwarded input changed: %q", got)
						}
					}
				}
				gateway.Close()
				events := logger.Recent(100)
				if len(events) != len(expected) {
					t.Fatalf("audits=%d want=%d", len(events), len(expected))
				}
				for _, event := range events {
					want, ok := expected[event.URI]
					if !ok {
						t.Errorf("unexpected audit %+v", event)
						continue
					}
					delete(expected, event.URI)
					score, status, id := 0, 200, ""
					// A pass/noscore match still owns its zero-score finding and audit ID.
					if want.findings > 0 {
						id = "918280"
					}
					if want.block {
						score, status, id = 5, 403, "918280"
					}
					if event.Findings != want.findings || event.Score != score || event.Status != status || event.RuleID != id || event.ScoreOnly {
						t.Errorf("audit=%+v want=%+v score=%d status=%d id=%s", event, want, score, status, id)
					}
					if !want.block && event.Action != "pass" {
						t.Errorf("allow action=%s", event.Action)
					}
				}
				if len(expected) != 0 {
					t.Errorf("missing audits=%v", expected)
				}
				if bans := rt.Fusion().Bans(); len(bans) != 0 {
					t.Errorf("unexpected bans=%+v", bans)
				}
			})
		}
	}
}
