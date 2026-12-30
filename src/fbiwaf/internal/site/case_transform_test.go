package site

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
	"fbiwaf/internal/fusion"
	"fbiwaf/internal/rules"
)

func TestCaseTransformGateway(t *testing.T) {
	// Wire operands and declared outputs are ASCII hex. Only the rule pipeline
	// decodes them, so URL parsing cannot normalize Unicode, NUL, or invalid UTF-8.
	// Unicode fixtures include Kelvin sign, long s, accented Latin, and Greek.
	requests, expectedHits, hits := 0, 0, 0
	defer func() {
		t.Logf("case gateway: fixtures=12 modes=2 HTTP requests=%d expected_hits=%d actual_403=%d", requests, expectedHits, hits)
	}()
	for _, f := range []struct {
		name, transform, input, target string
		hit                            bool
	}{
		{"lower_ascii", "lowercase", "41625a7a30395f00", "61627a7a30395f00", true},
		{"upper_ascii", "uppercase", "41625a7a30395f00", "41425a5a30395f00", true},
		{"lower_ascii_original_rejected", "lowercase", "41625a7a30395f00", "41625a7a30395f00", false},
		{"upper_ascii_original_rejected", "uppercase", "41625a7a30395f00", "41625a7a30395f00", false},
		{"lower_unicode_preserved", "lowercase", "41e284aac389cea3c5bf5a", "61e284aac389cea3c5bf7a", true},
		{"lower_unicode_fold_rejected", "lowercase", "41e284aac389cea3c5bf5a", "616bc3a9cf83c5bf7a", false},
		{"upper_unicode_preserved", "uppercase", "61c5bfc3a9cf83e284aa7a", "41c5bfc3a9cf83e284aa5a", true},
		{"upper_unicode_fold_rejected", "uppercase", "61c5bfc3a9cf83e284aa7a", "4153c389cea3e284aa5a", false},
		{"lower_invalid_utf8_preserved", "lowercase", "ff410080c3285a", "ff610080c3287a", true},
		{"lower_invalid_utf8_replacement_rejected", "lowercase", "ff410080c3285a", "efbfbd6100efbfbdefbfbd287a", false},
		{"upper_invalid_utf8_preserved", "uppercase", "ff610080c3287a", "ff410080c3285a", true},
		{"upper_invalid_utf8_replacement_rejected", "uppercase", "ff610080c3287a", "efbfbd4100efbfbdefbfbd285a", false},
	} {
		for _, fused := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/fusion_%t", f.name, fused), func(t *testing.T) {
				var calls atomic.Int32
				origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					body, err := io.ReadAll(r.Body)
					if err != nil {
						t.Error(err)
					}
					_, _ = io.WriteString(w, r.Proto+"\n"+r.RequestURI+"\n"+string(body))
				}))
				t.Cleanup(origin.Close)
				logger, err := audit.New(t.TempDir(), 1, 100, false)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = logger.Close() })
				body := fmt.Sprintf(`SecRule ARGS:token "@streq %s" "id:918460,phase:2,t:none,t:hexDecode,t:%s,t:hexEncode,deny,status:403,log,msg:'case gateway fixture',severity:'CRITICAL'"`, f.target, f.transform)
				engine := rules.New(rules.Options{})
				engine.Load(map[string]string{"case.conf": body})
				if errs := engine.Stats().Errors; len(errs) != 0 {
					t.Fatal(errs)
				}
				var policy *fusion.Policy
				if fused {
					p := fusion.DefaultPolicy()
					p.EnableSemantic, p.AutoBanTTLSec = false, 0
					policy = &p
				}
				rt := New(&config.Config{Mode: "block", Sites: []config.Site{{ID: "case", Domains: []string{"*"}, Upstream: origin.URL, Fusion: policy}}}, engine, logger)
				t.Cleanup(rt.Close)
				gateway := httptest.NewServer(rt)
				t.Cleanup(gateway.Close)
				client := gateway.Client()
				client.Timeout = 5 * time.Second
				wantEvents := make(map[string]bool)
				for _, form := range []bool{false, true} {
					for i, value := range []string{"7e6265666f72657e", f.input, "7e61667465727e"} {
						block := i == 1 && f.hit
						// The candidate in other must not affect isolated ARGS:token.
						args := "other=" + f.input + "&token=" + value
						uri := fmt.Sprintf("/case//wire/%%2e/%t/%d?keep=%%2f+%%20", form, i)
						method, wireBody := http.MethodGet, ""
						if form {
							method, wireBody = http.MethodPost, args+"&keep=%2f+%20"
						} else {
							uri += "&" + args
						}
						wantEvents[uri] = block
						req, err := http.NewRequest(method, gateway.URL+uri, strings.NewReader(wireBody))
						if err != nil {
							t.Fatal(err)
						}
						if form {
							req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
						}
						before := calls.Load()
						requests++
						if block {
							expectedHits++
						}
						resp, err := client.Do(req)
						if err != nil {
							t.Fatal(err)
						}
						if resp.StatusCode == http.StatusForbidden {
							hits++
						}
						got, readErr := io.ReadAll(resp.Body)
						_ = resp.Body.Close()
						wantStatus, wantCalls := http.StatusOK, before+1
						if block {
							wantStatus, wantCalls = http.StatusForbidden, before
						}
						if readErr != nil || resp.StatusCode != wantStatus || calls.Load() != wantCalls {
							t.Errorf("form=%t transaction=%d hex=%q status=%d want=%d origin_calls=%d want=%d read_error=%v", form, i, value, resp.StatusCode, wantStatus, calls.Load(), wantCalls, readErr)
						}
						if !block && resp.StatusCode == http.StatusOK && string(got) != "HTTP/1.1\n"+uri+"\n"+wireBody {
							t.Errorf("forwarded request=%q want unchanged %q", got, "HTTP/1.1\n"+uri+"\n"+wireBody)
						}
					}
				}
				gateway.Close()
				events := logger.Recent(100)
				if len(events) != len(wantEvents) {
					t.Fatalf("request audit count=%d want=%d", len(events), len(wantEvents))
				}
				for _, event := range events {
					block, ok := wantEvents[event.URI]
					if !ok {
						t.Errorf("unexpected audit URI: %+v", event)
						continue
					}
					delete(wantEvents, event.URI)
					if block {
						if event.RuleID != "918460" || event.ScoreOnly || event.Findings != 1 || event.Score != 5 || event.Status != 403 || (event.Action != "deny" && event.Action != "block") {
							t.Errorf("case match lost single deny identity: %+v", event)
						}
					} else if event.RuleID != "" || event.Findings != 0 || event.Score != 0 || event.Status != 200 || event.Action != "pass" {
						t.Errorf("nonmatch gained detection effects: %+v", event)
					}
				}
				if len(wantEvents) != 0 {
					t.Errorf("missing request audits: %v", wantEvents)
				}
				if bans := rt.Fusion().Bans(); len(bans) != 0 {
					t.Errorf("case fixture created IP bans: %+v", bans)
				}
			})
		}
	}
}
