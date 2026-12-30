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

func TestEscapeTransformGateway(t *testing.T) {
	// Expected bytes follow ModSecurity js_decode.cc and escape_seq_decode.cc.
	// hexEncode makes binary output and literal quotes/backslashes safe rule operands.
	for _, transform := range []string{"jsDecode", "escapeSeqDecode"} {
		type escapeFixture struct {
			name, input, jsHex, ansiHex string
			match                       bool
		}
		fixtures := []escapeFixture{
			{"normal_unchanged", "normal", "6e6f726d616c", "6e6f726d616c", true},
			{"normal_negative", "normal", "70726976617465", "70726976617465", false},
			{"octal_private", `\160\162\151\166\141\164\145`, "70726976617465", "70726976617465", true},
			{"named_controls", `\a\b\f\n\r\t\v`, "07080c0a0d090b", "07080c0a0d090b", true},
			{"unknown_escapes", `\q\z\8\9`, "717a3839", "717a3839", true},
			{"quoted_punctuation", `\'\"\?`, "27223f", "27223f", true},
			{"double_backslash", `\\`, "5c", "5c", true},
			{"trailing_backslash", `end\`, "656e645c", "656e645c", true},
			{"lowercase_hex", `\x70rivate`, "70726976617465", "70726976617465", true},
			{"uppercase_hex_difference", `\X41`, "583431", "41", true},
			{"octal_777_difference", `\777`, "3f37", "ff", true},
			{"octal_400_difference", `\400`, "2030", "00", true},
			{"unicode_low_byte_difference", `\u0170rivate`, "70726976617465", "7530313730726976617465", true},
			{"unicode_fullwidth_difference", `\uFF50rivate`, "70726976617465", "7546463530726976617465", true},
			{"uppercase_unicode_unknown", `\U0070rivate`, "5530303730726976617465", "5530303730726976617465", true},
			{"malformed_hex", `\x4z`, "78347a", "78347a", true},
			{"malformed_unicode", `\u12z4`, "7531327a34", "7531327a34", true},
			{"single_pass_literal", `\\x41`, "5c783431", "5c783431", true},
			{"single_pass_negative", `\\x41`, "41", "41", false},
		}
		if transform == "escapeSeqDecode" {
			fixtures = append(fixtures,
				escapeFixture{"unicode_not_private", `\u0070rivate`, "70726976617465", "70726976617465", false},
				escapeFixture{"fullwidth_not_private", `\uFF50rivate`, "70726976617465", "70726976617465", false},
			)
		}
		for _, fixture := range fixtures {
			for _, fused := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/fusion_%t", transform, fixture.name, fused), func(t *testing.T) {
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
					target := fixture.jsHex
					if transform == "escapeSeqDecode" {
						target = fixture.ansiHex
					}
					body := fmt.Sprintf(`SecRule ARGS:token "@streq %s" "id:918100,phase:2,t:none,t:%s,t:hexEncode,deny,status:403,log,msg:'escape transform gateway fixture',severity:'CRITICAL'"`, target, transform)
					engine := rules.New(rules.Options{})
					engine.Load(map[string]string{"escape-transform.conf": body})
					if errs := engine.Stats().Errors; len(errs) != 0 {
						t.Fatal(errs)
					}
					var policy *fusion.Policy
					if fused {
						p := fusion.DefaultPolicy()
						p.EnableSemantic, p.AutoBanTTLSec = false, 0
						policy = &p
					}
					rt := New(&config.Config{Mode: "block", Sites: []config.Site{{ID: "escape-transform", Domains: []string{"*"}, Upstream: origin.URL, Fusion: policy}}}, engine, logger)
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
						}{
							{"near_miss", "different", false}, {"transformed", fixture.input, fixture.match}, {"after_hit_near_miss", "different", false},
						} {
							// Percent-escape every source backslash to isolate the rule from the raw URI guard.
							token := "token=" + url.QueryEscape(tc.value)
							uri := fmt.Sprintf("/escape-transform//wire/%%2e/%t/%d?keep=%%2f+%%20", form, i)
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
							if event.RuleID != "918100" || event.ScoreOnly || event.Findings != 1 || event.Status != 403 || (event.Action != "deny" && event.Action != "block") {
								t.Errorf("escape match lost deny rule identity: %+v", event)
							}
						} else if event.RuleID != "" || event.Findings != 0 || event.Score != 0 || event.Status != 200 || event.Action != "pass" {
							t.Errorf("nonmatching escape gained detection effects: %+v", event)
						}
					}
					if len(wantEvents) != 0 {
						t.Errorf("missing request audits: %v", wantEvents)
					}
					if bans := rt.Fusion().Bans(); len(bans) != 0 {
						t.Errorf("escape fixture created IP bans: %+v", bans)
					}
				})
			}
		}
	}
}
