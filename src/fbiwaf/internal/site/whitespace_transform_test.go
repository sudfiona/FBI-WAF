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

func TestWhitespaceTransformGateway(t *testing.T) {
	// Wire operands and declared outputs are ASCII hex. Only the rule pipeline
	// decodes them, so URL parsing cannot normalize Unicode, NUL, or invalid UTF-8.
	// Compression folds only ASCII 09..0d/20, retaining edge runs as SPACE. Removal also deletes EACH c2/a0 BYTE, not Unicode whitespace: c285 -> 85 and c2a1 -> a1.
	requests, expectedHits, hits := 0, 0, 0
	defer func() {
		t.Logf("whitespace gateway: fixtures=12 modes=2 HTTP requests=%d expected_hits=%d actual_403=%d", requests, expectedHits, hits)
		if requests != 144 || expectedHits != 32 || hits != 32 {
			t.Errorf("incomplete whitespace gateway coverage: requests=%d expected_hits=%d actual_403=%d want=144/32/32", requests, expectedHits, hits)
		}
	}()
	for _, f := range []struct {
		name, transform, input, target string
		hit                            bool
	}{
		{"compress_ascii_runs_including_edges", "compressWhitespace", "090a0b0c0d204109200a42200d0c0b0a09", "2041204220", true},
		{"compress_all_ascii_space_to_one", "compressWhitespace", "090a0b0c0d2020", "20", true},
		{"compress_old_trimmed_output_rejected", "compressWhitespace", "090a0b0c0d204109200a42200d0c0b0a09", "412042", false},
		{"compress_unicode_preserved", "compressWhitespace", "41c2a0c285e3808042090a43", "41c2a0c285e38080422043", true},
		{"compress_old_unicode_fold_rejected", "compressWhitespace", "41c2a0c285e3808042090a43", "4120422043", false},
		{"compress_nul_invalid_preserved", "compressWhitespace", "200900ff4180c328000c0d", "2000ff4180c3280020", true},
		{"remove_nbsp_and_individual_c2_a0_bytes", "removeWhitespace", "41c2a042c243a044", "41424344", true},
		{"remove_c285_c2a1_leave_fragments", "removeWhitespace", "41c28542c2a143", "418542a143", true},
		{"remove_other_unicode_raw85_preserved", "removeWhitespace", "4185e3808042090a43", "4185e380804243", true},
		{"remove_old_unicode_fields_output_rejected", "removeWhitespace", "4185e3808042090a43", "41854243", false},
		{"remove_ascii_nul_invalid_preserved", "removeWhitespace", "090a0b0c0d204100ff85204200", "4100ff854200", true},
		{"remove_old_individual_byte_preservation_rejected", "removeWhitespace", "41c2a042c243a044", "4142c243a044", false},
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
				body := fmt.Sprintf(`SecRule ARGS:token "@streq %s" "id:918480,phase:2,t:none,t:hexDecode,t:%s,t:hexEncode,deny,status:403,log,msg:'whitespace gateway fixture',severity:'CRITICAL'"`, f.target, f.transform)
				engine := rules.New(rules.Options{})
				engine.Load(map[string]string{"whitespace.conf": body})
				if errs := engine.Stats().Errors; len(errs) != 0 {
					t.Fatal(errs)
				}
				var policy *fusion.Policy
				if fused {
					p := fusion.DefaultPolicy()
					p.EnableSemantic, p.AutoBanTTLSec = false, 0
					policy = &p
				}
				rt := New(&config.Config{Mode: "block", Sites: []config.Site{{ID: "whitespace", Domains: []string{"*"}, Upstream: origin.URL, Fusion: policy}}}, engine, logger)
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
						uri := fmt.Sprintf("/whitespace//wire/%%2e/%t/%d?keep=%%2f+%%20", form, i)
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
						if event.RuleID != "918480" || event.ScoreOnly || event.Findings != 1 || event.Score != 5 || event.Status != 403 || (event.Action != "deny" && event.Action != "block") {
							t.Errorf("whitespace match lost single deny identity: %+v", event)
						}
					} else if event.RuleID != "" || event.Findings != 0 || event.Score != 0 || event.Status != 200 || event.Action != "pass" {
						t.Errorf("nonmatch gained detection effects: %+v", event)
					}
				}
				if len(wantEvents) != 0 {
					t.Errorf("missing request audits: %v", wantEvents)
				}
				if bans := rt.Fusion().Bans(); len(bans) != 0 {
					t.Errorf("whitespace fixture created IP bans: %+v", bans)
				}
			})
		}
	}
}
