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

func TestTrimTransformGateway(t *testing.T) {
	// Wire operands and declared outputs are ASCII hex. Only the rule pipeline
	// decodes them, so URL parsing cannot normalize Unicode, NUL, or invalid UTF-8.
	// Whitespace is exactly C-locale bytes 09..0d and 20; NBSP, NEL, and ideographic space survive.
	requests, expectedHits, hits := 0, 0, 0
	defer func() {
		t.Logf("trim gateway: fixtures=12 modes=2 HTTP requests=%d expected_hits=%d actual_403=%d", requests, expectedHits, hits)
		if requests != 144 || expectedHits != 36 || hits != 36 {
			t.Errorf("incomplete trim gateway coverage: requests=%d expected_hits=%d actual_403=%d want=144/36/36", requests, expectedHits, hits)
		}
	}()
	for _, f := range []struct {
		name, transform, input, target string
		hit                            bool
	}{
		{"trim_six_ascii_internal_preserved", "trim", "090a0b0c0d2041090a0b0c0d2042200d0c0b0a09", "41090a0b0c0d2042", true},
		{"trim_unicode_preserved", "trim", "20c2a0c285e3808041e38080c285c2a020", "c2a0c285e3808041e38080c285c2a0", true},
		{"trim_old_unicode_output_rejected", "trim", "20c2a0c285e3808041e38080c285c2a020", "41", false},
		{"trim_nul_invalid_preserved", "trim", "200900ff4180c328000c0d", "00ff4180c32800", true},
		{"trimleft_six_ascii_internal_right_preserved", "trimleft", "090a0b0c0d2041090a0b0c0d2042200d0c0b0a09", "41090a0b0c0d2042200d0c0b0a09", true},
		{"trimleft_old_vt_ff_output_rejected", "trimleft", "0b0c204100", "0b0c204100", false},
		{"trimleft_unicode_right_preserved", "trimleft", "20c2a0c285e38080410b0c", "c2a0c285e38080410b0c", true},
		{"trimleft_nul_invalid_right_preserved", "trimleft", "200900ff4180c328000b0c20", "00ff4180c328000b0c20", true},
		{"trimright_six_ascii_internal_left_preserved", "trimright", "090a0b0c0d2041090a0b0c0d2042200d0c0b0a09", "090a0b0c0d2041090a0b0c0d2042", true},
		{"trimright_old_vt_ff_output_rejected", "trimright", "0041200c0b", "0041200c0b", false},
		{"trimright_unicode_left_preserved", "trimright", "0b0c41e38080c285c2a020", "0b0c41e38080c285c2a0", true},
		{"trimright_nul_invalid_left_preserved", "trimright", "200b0c00ff4180c32800090d20", "200b0c00ff4180c32800", true},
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
				body := fmt.Sprintf(`SecRule ARGS:token "@streq %s" "id:918470,phase:2,t:none,t:hexDecode,t:%s,t:hexEncode,deny,status:403,log,msg:'trim gateway fixture',severity:'CRITICAL'"`, f.target, f.transform)
				engine := rules.New(rules.Options{})
				engine.Load(map[string]string{"trim.conf": body})
				if errs := engine.Stats().Errors; len(errs) != 0 {
					t.Fatal(errs)
				}
				var policy *fusion.Policy
				if fused {
					p := fusion.DefaultPolicy()
					p.EnableSemantic, p.AutoBanTTLSec = false, 0
					policy = &p
				}
				rt := New(&config.Config{Mode: "block", Sites: []config.Site{{ID: "trim", Domains: []string{"*"}, Upstream: origin.URL, Fusion: policy}}}, engine, logger)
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
						uri := fmt.Sprintf("/trim//wire/%%2e/%t/%d?keep=%%2f+%%20", form, i)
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
						if event.RuleID != "918470" || event.ScoreOnly || event.Findings != 1 || event.Score != 5 || event.Status != 403 || (event.Action != "deny" && event.Action != "block") {
							t.Errorf("trim match lost single deny identity: %+v", event)
						}
					} else if event.RuleID != "" || event.Findings != 0 || event.Score != 0 || event.Status != 200 || event.Action != "pass" {
						t.Errorf("nonmatch gained detection effects: %+v", event)
					}
				}
				if len(wantEvents) != 0 {
					t.Errorf("missing request audits: %v", wantEvents)
				}
				if bans := rt.Fusion().Bans(); len(bans) != 0 {
					t.Errorf("trim fixture created IP bans: %+v", bans)
				}
			})
		}
	}
}
