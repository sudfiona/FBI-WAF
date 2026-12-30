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
	"time"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
	"fbiwaf/internal/fusion"
	"fbiwaf/internal/rules"
)

func TestNoneTransformGateway(t *testing.T) {
	// Expectations follow the declarations: none cancels preceding transforms;
	// query/form decoding belongs to HTTP parsing and occurs before rule transforms.
	requests, expectedHits, hits := 0, 0, 0
	defer func() {
		t.Logf("none gateway: fixtures=12 modes=2 HTTP requests=%d expected_hits=%d actual_403=%d", requests, expectedHits, hits)
	}()
	for _, f := range []struct {
		name, transforms, input, target string
		hit, negate, chain              bool
	}{
		{"case_reset_hit", "t:lowercase,t:none", "PRIVATE", "PRIVATE", true, false, false},
		{"case_reset_miss", "t:lowercase,t:none", "PRIVATE", "private", false, false, false},
		{"decode_cancelled_hit", "t:urlDecode,t:none", "%70rivate", "%70rivate", true, false, false},
		{"decode_cancelled_miss", "t:urlDecode,t:none", "%70rivate", "private", false, false, false},
		{"last_reset_wins", "t:lowercase,t:none,t:uppercase,T:NoNe", "PrIvAtE", "PrIvAtE", true, false, false},
		{"decode_after_reset", "t:lowercase,t:NoNe,t:urlDecode", "%50RIVATE", "PRIVATE", true, false, false},
		{"lowercase_after_reset", "t:uppercase,t:none,t:lowercase", "PrIvAtE", "private", true, false, false},
		{"negation_hit", "t:lowercase,t:none", "PRIVATE", "private", true, true, false},
		{"negation_miss", "t:lowercase,t:none", "PRIVATE", "PRIVATE", false, true, false},
		{"chain_child_reset_hit", "t:lowercase,t:none", "PRIVATE", "PRIVATE", true, false, true},
		{"chain_child_reset_miss", "t:lowercase,t:none", "PRIVATE", "private", false, false, true},
		{"none_only_control", "T:NoNe", "PrIvAtE", "PrIvAtE", true, false, false},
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
				op := "@streq"
				if f.negate {
					op = "!" + op
				}
				body := fmt.Sprintf(`SecRule ARGS:token "%s %s" "id:918300,phase:2,%s,deny,status:403,log,msg:'none gateway fixture',severity:'CRITICAL'"`, op, f.target, f.transforms)
				if f.chain {
					body = `SecRule ARGS:gate "@streq ready" "id:918300,phase:2,t:none,deny,status:403,log,msg:'none chain fixture',severity:'CRITICAL',chain"` + "\n" +
						fmt.Sprintf(`SecRule ARGS:token "%s %s" "%s"`, op, f.target, f.transforms)
				}
				engine := rules.New(rules.Options{})
				engine.Load(map[string]string{"none.conf": body})
				if errs := engine.Stats().Errors; len(errs) != 0 {
					t.Fatal(errs)
				}
				var policy *fusion.Policy
				if fused {
					p := fusion.DefaultPolicy()
					p.EnableSemantic, p.AutoBanTTLSec = false, 0
					policy = &p
				}
				rt := New(&config.Config{Mode: "block", Sites: []config.Site{{ID: "none", Domains: []string{"*"}, Upstream: origin.URL, Fusion: policy}}}, engine, logger)
				t.Cleanup(rt.Close)
				gateway := httptest.NewServer(rt)
				t.Cleanup(gateway.Close)
				client := gateway.Client()
				client.Timeout = 5 * time.Second
				wantEvents := make(map[string]bool)
				for _, form := range []bool{false, true} {
					control := "~near-miss~"
					if f.negate {
						control = f.target
					}
					for i, value := range []string{control, f.input, control} {
						block := i == 1 && f.hit
						// The candidate in other must not affect the isolated ARGS:token.
						args := "gate=ready&other=" + url.QueryEscape(f.input) + "&token=" + url.QueryEscape(value)
						uri := fmt.Sprintf("/none//wire/%%2e/%t/%d?keep=%%2f+%%20", form, i)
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
							t.Errorf("form=%t transaction=%d value=%q status=%d want=%d origin_calls=%d want=%d read_error=%v", form, i, value, resp.StatusCode, wantStatus, calls.Load(), wantCalls, readErr)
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
						if event.RuleID != "918300" || event.ScoreOnly || event.Findings != 1 || event.Score != 5 || event.Status != 403 || (event.Action != "deny" && event.Action != "block") {
							t.Errorf("none match lost single deny identity: %+v", event)
						}
					} else if event.RuleID != "" || event.Findings != 0 || event.Score != 0 || event.Status != 200 || event.Action != "pass" {
						t.Errorf("nonmatch gained detection effects: %+v", event)
					}
				}
				if len(wantEvents) != 0 {
					t.Errorf("missing request audits: %v", wantEvents)
				}
				if bans := rt.Fusion().Bans(); len(bans) != 0 {
					t.Errorf("none fixture created IP bans: %+v", bans)
				}
			})
		}
	}
}
