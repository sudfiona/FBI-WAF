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

// ModSecurity v3.0.14 parity_even_7bit.h counts ALL EIGHT input bits before setting bit 7.
// Literal outputs cover byte order, NUL, invalid UTF-8, and Unicode bytes; no Transform oracle.
func TestParityTransformGateway(t *testing.T) {
	requests, expectedHits, hits := 0, 0, 0
	defer func() {
		t.Logf("parity gateway: fixtures=12 modes=2 HTTP requests=%d expected_hits=%d actual_403=%d", requests, expectedHits, hits)
		if requests != 144 || expectedHits != 32 || hits != 32 {
			t.Errorf("incomplete parity gateway coverage: requests=%d expected_hits=%d actual_403=%d want=144/32/32", requests, expectedHits, hits)
		}
	}()
	for _, f := range []struct {
		name, transform, input, target string
		hit                            bool
	}{
		{"even_all_eight_bits", "parityEven7bit", "00018081ff", "008180017f", true},
		{"even_unicode_bytes", "parityEven7bit", "c2a0e4b8ad", "c2206438ad", true},
		{"even_nul_invalid_utf8", "parityEven7bit", "00ffc32880", "007f432880", true},
		{"even_repeated_order", "parityEven7bit", "01810181", "81018101", true},
		{"even_identity_rejected", "parityEven7bit", "00018081ff", "00018081ff", false},
		{"even_low_seven_parity_rejected", "parityEven7bit", "00018081ff", "00810081ff", false},
		{"odd_all_eight_bits", "parityOdd7bit", "00018081ff", "80010081ff", true},
		{"odd_unicode_bytes", "parityOdd7bit", "c2a0e4b8ad", "42a0e4b82d", true},
		{"odd_nul_invalid_utf8", "parityOdd7bit", "00ffc32880", "80ffc3a800", true},
		{"odd_repeated_order", "parityOdd7bit", "00800080", "80008000", true},
		{"odd_identity_rejected", "parityOdd7bit", "00018081ff", "00018081ff", false},
		{"odd_low_seven_parity_rejected", "parityOdd7bit", "00018081ff", "800180017f", false},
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
				body := fmt.Sprintf(`SecRule ARGS:token "@streq %s" "id:918490,phase:2,t:none,t:hexDecode,t:%s,t:hexEncode,deny,status:403,log,msg:'parity gateway fixture',severity:'CRITICAL'"`, f.target, f.transform)
				engine := rules.New(rules.Options{})
				engine.Load(map[string]string{"parity.conf": body})
				if errs := engine.Stats().Errors; len(errs) != 0 {
					t.Fatal(errs)
				}
				var policy *fusion.Policy
				if fused {
					p := fusion.DefaultPolicy()
					p.EnableSemantic, p.AutoBanTTLSec = false, 0
					policy = &p
				}
				rt := New(&config.Config{Mode: "block", Sites: []config.Site{{ID: "parity", Domains: []string{"*"}, Upstream: origin.URL, Fusion: policy}}}, engine, logger)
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
						uri := fmt.Sprintf("/parity//wire/%%2e/%t/%d?keep=%%2f+%%20", form, i)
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
						if event.RuleID != "918490" || event.ScoreOnly || event.Findings != 1 || event.Score != 5 || event.Status != 403 || (event.Action != "deny" && event.Action != "block") {
							t.Errorf("parity match lost single deny identity: %+v", event)
						}
					} else if event.RuleID != "" || event.Findings != 0 || event.Score != 0 || event.Status != 200 || event.Action != "pass" {
						t.Errorf("nonmatch gained detection effects: %+v", event)
					}
				}
				if len(wantEvents) != 0 {
					t.Errorf("missing request audits: %v", wantEvents)
				}
				if bans := rt.Fusion().Bans(); len(bans) != 0 {
					t.Errorf("parity fixture created IP bans: %+v", bans)
				}
			})
		}
	}
}
