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

func TestByteRangeGateway(t *testing.T) {
	requests, blocked := 0, 0
	defer func() {
		t.Logf("byte range gateway: fixtures=6 modes=2 requests=%d actual_403=%d", requests, blocked)
	}()
	for _, f := range []struct {
		name, input, op   string
		missing, bad, hit bool
	}{
		{"spaced_binary_allowed", "00414243ff", "@validateByteRange 0, 65 - 67 ,255", false, false, false},
		{"outside_byte", "44", "@validateByteRange 0, 65 - 67 ,255", false, false, true},
		{"negated_allowed", "41", "!@validateByteRange 0, 65 - 67 ,255", false, false, true},
		{"empty_value", "", "@validateByteRange 0, 65 - 67 ,255", false, false, false},
		{"missing_negation", "41", "!@validateByteRange 0, 65 - 67 ,255", true, false, false},
		{"invalid_child_chain", "41", "@validateByteRange 65,bad", false, true, false},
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
				body := fmt.Sprintf(`SecRule ARGS:token "%s" "id:918290,phase:2,t:none,t:hexDecode,deny,status:403,severity:'CRITICAL'"`, f.op)
				if f.bad {
					body = `SecRule ARGS:token "@streq A" "id:918290,phase:2,t:none,t:hexDecode,deny,status:403,setvar:tx.leaked=1,chain,severity:'CRITICAL'"` + "\n" +
						`SecRule ARGS:token "@validateByteRange 65,bad" "t:none,t:hexDecode,chain"` + "\n" +
						`SecRule ARGS:token "@streq A" "t:none,t:hexDecode,setvar:tx.leaked=1"` + "\n" +
						`SecRule TX:leaked "@streq 1" "id:918291,phase:2,deny,status:403,severity:'CRITICAL'"` + "\n" +
						`SecRule ARGS:token "@streq D" "id:918292,phase:2,t:none,t:hexDecode,deny,status:403,severity:'CRITICAL'"`
				}
				engine := rules.New(rules.Options{})
				engine.Load(map[string]string{"byte-range.conf": body})
				if errs := engine.Stats().Errors; (len(errs) > 0) != f.bad {
					t.Errorf("parse errors=%v bad_configuration=%t", errs, f.bad)
				}
				var policy *fusion.Policy
				if fused {
					p := fusion.DefaultPolicy()
					p.EnableSemantic = false
					p.AutoBanTTLSec = 0
					policy = &p
				}
				rt := New(&config.Config{Mode: "block", Sites: []config.Site{{ID: "byte-range", Domains: []string{"*"}, Upstream: origin.URL, Fusion: policy}}}, engine, logger)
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
						if f.bad && i == 2 {
							token += "&token=44"
						}
						uri := fmt.Sprintf("/byte-range//wire/%%2e/%t/%d?keep=%%2f+%%20", form, i)
						method, wireBody := "GET", ""
						if form {
							method = "POST"
							wireBody = token + "&keep=%2f+%20"
						} else {
							uri += "&" + token
						}
						hit := i == 1 && f.hit
						block := hit || (f.bad && i == 2)
						findings := 0
						if block {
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
						id = "918290"
					}
					if want.block {
						score, status, id = 5, 403, "918290"
						if f.bad {
							id = "918292"
						}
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
