package site

import (
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
	"fbiwaf/internal/fusion"
	"fbiwaf/internal/rules"
)

func TestLoadOrderGateway(t *testing.T) {
	requests, blocks, origins, reloads := 0, 0, 0, 0
	defer func() {
		t.Logf("load order gateway: reloads=%d requests=%d actual_blocks=%d origin_calls=%d", reloads, requests, blocks, origins)
	}()
	for _, fixture := range []string{"macro", "allow_before_deny"} {
		for _, fused := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/fusion_%t", fixture, fused), func(t *testing.T) {
				var calls atomic.Int32
				origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					b, _ := io.ReadAll(r.Body)
					fmt.Fprintf(w, "%s\n%s\n%s\n%s", r.Method, r.Proto, r.RequestURI, b)
				}))
				defer origin.Close()
				logger, err := audit.New(t.TempDir(), 1, 1000, false)
				if err != nil {
					t.Fatal(err)
				}
				defer logger.Close()
				engine := rules.New(rules.Options{})
				var policy *fusion.Policy
				if fused {
					p := fusion.DefaultPolicy()
					p.EnableSemantic = false
					p.AutoBanTTLSec = 0
					policy = &p
				}
				rt := New(&config.Config{Mode: "block", Sites: []config.Site{{ID: "order", Domains: []string{"*"}, Upstream: origin.URL, Fusion: policy}}}, engine, logger)
				defer rt.Close()
				gateway := httptest.NewServer(rt)
				defer gateway.Close()
				client := gateway.Client()
				client.Timeout = 5 * time.Second
				names := []string{"00-init.conf", "10-guard.conf", "20-empty.conf", "30-empty.conf", "40-empty.conf", "50-empty.conf", "60-empty.conf", "70-empty.conf"}
				bodies := map[string]string{"00-init.conf": `SecAction "id:999999,phase:2,pass,nolog,noscore,setvar:tx.target=hit"`, "10-guard.conf": `SecRule ARGS:token "@streq %{tx.target}" "id:1,phase:2,deny,status:403,log,msg:'ordered macro',severity:'CRITICAL'"`}
				if fixture == "allow_before_deny" {
					bodies["00-init.conf"] = `SecRule ARGS:token "@streq hit" "id:999999,phase:2,allow,noscore,nolog"`
					bodies["10-guard.conf"] = `SecRule ARGS:token "@streq hit" "id:1,phase:2,deny,status:403,log,msg:'ordered deny',severity:'CRITICAL'"`
				}
				wantEvents := map[string]bool{}
				for reload := 0; reload < 64; reload++ {
					order := rand.New(rand.NewSource(int64(reload + 1))).Perm(len(names))
					files := map[string]string{}
					for _, i := range order {
						files[names[i]] = bodies[names[i]]
					}
					engine.Load(files)
					reloads++
					if s := engine.Stats(); len(s.Errors) != 0 {
						t.Fatal(s.Errors)
					} else if !reflect.DeepEqual(s.Files, names) {
						t.Errorf("reload %d Files=%v want=%v", reload, s.Files, names)
					}
					for _, form := range []bool{false, true} {
						for _, hit := range []bool{false, true, false} {
							token := "miss"
							if hit {
								token = "hit"
							}
							uri := fmt.Sprintf("/order//%%2e/%d/%d?keep=%%2f+%%20", reload, requests)
							method, body := "GET", ""
							if form {
								method, body = "POST", "token="+token+"&keep=%2f+%20"
							} else {
								uri += "&token=" + token
							}
							block := hit && (fixture == "macro" || fused)
							wantEvents[uri] = block
							req, _ := http.NewRequest(method, gateway.URL+uri, strings.NewReader(body))
							if form {
								req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
							}
							before := calls.Load()
							requests++
							resp, err := client.Do(req)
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
								blocks++
							}
							if resp.StatusCode != wantStatus || calls.Load() != wantCalls {
								t.Errorf("reload=%d method=%s token=%s status=%d want=%d origins=%d want=%d", reload, method, token, resp.StatusCode, wantStatus, calls.Load(), wantCalls)
							}
							if !block && string(got) != method+"\nHTTP/1.1\n"+uri+"\n"+body {
								t.Errorf("forwarded bytes changed: %q", got)
							}
						}
					}
				}
				gateway.Close()
				origins += int(calls.Load())
				events := logger.Recent(1000)
				if len(events) != len(wantEvents) {
					t.Errorf("audits=%d want=%d", len(events), len(wantEvents))
				}
				for _, e := range events {
					block, ok := wantEvents[e.URI]
					if !ok {
						t.Errorf("unexpected audit %+v", e)
						continue
					}
					delete(wantEvents, e.URI)
					if block {
						// Both gateway modes retain the zero-score initializer and one scoring guard.
						if e.RuleID != "1" || e.Findings != 2 || e.ScoreOnly || e.Status != 403 || e.Score != 5 {
							t.Errorf("deny audit identity/score: %+v", e)
						}
					} else if e.Score != 0 || e.Status != 200 {
						t.Errorf("allowed audit gained score: %+v", e)
					}
				}
				if len(wantEvents) != 0 {
					t.Errorf("missing audits=%d", len(wantEvents))
				}
				if bans := rt.Fusion().Bans(); len(bans) != 0 {
					t.Errorf("unexpected bans: %v", bans)
				}
			})
		}
	}
}
