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

func TestURLTransformGateway(t *testing.T) {
	for _, fixture := range []struct {
		name, transform, input, target string
		match                          bool
	}{
		{"unicode", "urlDecodeUni", "%u0070%u0072ivate", "private", true},
		{"uppercase_unicode", "urlDecodeUni", "%U0050", "P", true},
		{"fullwidth", "urlDecodeUni", "%uff50rivate", "private", true},
		{"low_byte", "urlDecodeUni", "%u0170rivate", "private", true},
		{"standard_malformed", "urlDecode", "bad%zz%41", "bad%zzA", true},
		{"unicode_malformed", "urlDecodeUni", "bad%uZZZZ%41", "bad%uZZZZA", true},
		{"standard_plus", "urlDecode", "a+b%2Bc", "a b+c", true},
		{"unicode_plus", "urlDecodeUni", "a+b%2Bc", "a b+c", true},
		{"standard_leaves_unicode", "urlDecode", "%u0070rivate", "private", false},
		{"unicode_one_pass", "urlDecodeUni", "%25u0070rivate", "private", false},
		{"unicode_two_passes", "urlDecodeUni,t:urlDecodeUni", "%25u0070rivate", "private", true},
		{"standard_then_unicode", "urlDecode,t:urlDecodeUni", "%25u0070rivate", "private", true},
		{"standard_one_pass", "urlDecode", "%2570rivate", "private", false},
		{"standard_two_passes", "urlDecode,t:urlDecode", "%2570rivate", "private", true},
	} {
		for _, fused := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/fusion_%t", fixture.name, fused), func(t *testing.T) {
				var calls atomic.Int32
				origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					body, err := io.ReadAll(r.Body)
					if err != nil {
						t.Error(err)
					}
					_, _ = io.WriteString(w, r.RequestURI+"\n"+string(body))
				}))
				t.Cleanup(origin.Close)
				logger, err := audit.New(t.TempDir(), 1, 100, false)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = logger.Close() })
				body := fmt.Sprintf(`SecRule ARGS:token "@streq %s" "id:918080,phase:2,t:none,t:%s,deny,status:403,log,msg:'URL transform gateway fixture',severity:'CRITICAL'"`, fixture.target, fixture.transform)
				engine := rules.New(rules.Options{})
				engine.Load(map[string]string{"url-transform.conf": body})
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
				rt := New(&config.Config{Mode: "block", Sites: []config.Site{{ID: "url-transform", Domains: []string{"*"}, Upstream: origin.URL, Fusion: policy}}}, engine, logger)
				t.Cleanup(rt.Close)
				gateway := httptest.NewServer(rt)
				t.Cleanup(gateway.Close)
				client := gateway.Client()
				client.Timeout = 5 * time.Second
				wantEvents := make(map[string]bool)
				var wantOriginCalls int32
				for _, form := range []bool{false, true} {
					for i, tc := range []struct {
						name, value string
						block       bool
					}{{"near_miss", "different", false}, {"transformed", fixture.input, fixture.match}, {"after_hit_near_miss", "different", false}} {
						// The HTTP argument parser removes this outer layer; the rule
						// transformation must receive the literal inner percent/plus bytes.
						token := "token=" + url.QueryEscape(tc.value)
						uri := fmt.Sprintf("/url-transform//wire/%%2e/%t/%d?keep=%%2f+%%20", form, i)
						method, wireBody := http.MethodGet, ""
						if form {
							method, wireBody = http.MethodPost, token+"&keep=%2f+%20"
						} else {
							uri += "&" + token
						}
						wantEvents[uri] = tc.block
						req, err := http.NewRequest(method, gateway.URL+uri, strings.NewReader(wireBody))
						if err != nil {
							t.Fatal(err)
						}
						if form {
							req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
						}
						before := calls.Load()
						resp, err := client.Do(req)
						if err != nil {
							t.Fatal(err)
						}
						got, readErr := io.ReadAll(resp.Body)
						_ = resp.Body.Close()
						wantStatus, wantCalls := http.StatusOK, before+1
						if tc.block {
							wantStatus, wantCalls = http.StatusForbidden, before
						} else {
							wantOriginCalls++
						}
						if readErr != nil || resp.StatusCode != wantStatus || calls.Load() != wantCalls {
							t.Errorf("form=%t %s value=%q: status=%d want=%d origin_calls=%d want=%d read_error=%v", form, tc.name, tc.value, resp.StatusCode, wantStatus, calls.Load(), wantCalls, readErr)
						}
						if !tc.block && resp.StatusCode == http.StatusOK && string(got) != uri+"\n"+wireBody {
							t.Errorf("form=%t %s: forwarded request=%q want unchanged %q", form, tc.name, got, uri+"\n"+wireBody)
						}
					}
				}
				if calls.Load() != wantOriginCalls {
					t.Errorf("total origin calls=%d want=%d", calls.Load(), wantOriginCalls)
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
						if event.RuleID != "918080" || event.ScoreOnly || event.Findings != 1 || event.Status != 403 || (event.Action != "deny" && event.Action != "block") {
							t.Errorf("URL match lost deny rule identity: %+v", event)
						}
					} else if event.RuleID != "" || event.Findings != 0 || event.Score != 0 || event.Status != 200 || event.Action != "pass" {
						t.Errorf("nonmatching URL gained detection effects: %+v", event)
					}
				}
				if len(wantEvents) != 0 {
					t.Errorf("missing request audits: %v", wantEvents)
				}
				if bans := rt.Fusion().Bans(); len(bans) != 0 {
					t.Errorf("URL transform fixture created IP bans: %+v", bans)
				}
			})
		}
	}
}
