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

func TestHexTransformGateway(t *testing.T) {
	for _, fixture := range []struct {
		name, transform, input, target string
		match                          bool
	}{
		{"encode_plain", "hexEncode", "private", "70726976617465", true},
		{"encode_binary", "hexEncode", "\x00A\x0f", "00410f", true},
		{"encode_binary_near_miss", "hexEncode", "\x00A\x0f", "004110", false},
		{"encode_one", "hexEncode", "\x01", "01", true},
		{"encode_utf8", "hexEncode", "é", "c3a9", true},
		{"encode_legacy_alias", "hextencode", "\x00A\x0f", "00410f", true},
		{"encode_roundtrip", "hexEncode,t:hexDecode", "private", "private", true},
		{"encode_binary_roundtrip", "hexEncode,t:hexDecode,t:hexEncode", "\x00\x01A\x0f", "0001410f", true},
		{"sql_inline", "sqlHexDecode", "left 0x70726976617465 right", "left private right", true},
		{"sql_upper_prefix", "sqlHexDecode", "0X50726976617465", "Private", true},
		{"sql_multiple", "sqlHexDecode", "0x41/0X42/0x43", "A/B/C", true},
		{"sql_adjacent_prefix_consumes_pair", "sqlHexDecode", "0x4140x42", "A@x42", true},
		{"sql_odd_nibble", "sqlHexDecode", "0x414", "A4", true},
		{"sql_local_malformed", "sqlHexDecode", "0x41zz0X42!0x4g", "AzzB!0x4g", true},
		{"sql_unmatched_prefix", "sqlHexDecode", "0x 0X4 0xGG 0x41", "0x 0X4 0xGG A", true},
		{"sql_single_pass", "sqlHexDecode", "0x30783431", "0x41", true},
		{"sql_no_recursive_match", "sqlHexDecode", "0x30783431", "A", false},
		{"sql_bare_hex_unchanged", "sqlHexDecode", "70726976617465", "private", false},
		{"sql_binary_output", "sqlHexDecode,t:hexEncode", "0x0001410f", "0001410f", true},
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
				body := fmt.Sprintf(`SecRule ARGS:token "@streq %s" "id:918090,phase:2,t:none,t:%s,deny,status:403,log,msg:'hex transform gateway fixture',severity:'CRITICAL'"`, fixture.target, fixture.transform)
				engine := rules.New(rules.Options{})
				engine.Load(map[string]string{"hex-transform.conf": body})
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
				rt := New(&config.Config{Mode: "block", Sites: []config.Site{{ID: "hex-transform", Domains: []string{"*"}, Upstream: origin.URL, Fusion: policy}}}, engine, logger)
				t.Cleanup(rt.Close)
				gateway := httptest.NewServer(rt)
				t.Cleanup(gateway.Close)
				client := gateway.Client()
				client.Timeout = 5 * time.Second
				wantEvents := make(map[string]bool)
				var wantOriginCalls int32
				for _, form := range []bool{false, true} {
					// Binary query values hit the independent raw-URI protocol guard.
					// Form transport isolates transform behavior and exact rule attribution.
					if !form && strings.ContainsAny(fixture.input, "\x00\x01\x0f") {
						continue
					}
					for i, tc := range []struct {
						name, value string
						block       bool
					}{{"near_miss", "different", false}, {"transformed", fixture.input, fixture.match}, {"after_hit_near_miss", "different", false}} {
						// Escape the transport layer so ARGS receives the exact binary/text input.
						token := "token=" + url.QueryEscape(tc.value)
						uri := fmt.Sprintf("/hex-transform//wire/%%2e/%t/%d?keep=%%2f+%%20", form, i)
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
						if event.RuleID != "918090" || event.ScoreOnly || event.Findings != 1 || event.Status != 403 || (event.Action != "deny" && event.Action != "block") {
							t.Errorf("hex match lost deny rule identity: %+v", event)
						}
					} else if event.RuleID != "" || event.Findings != 0 || event.Score != 0 || event.Status != 200 || event.Action != "pass" {
						t.Errorf("nonmatching hex gained detection effects: %+v", event)
					}
				}
				if len(wantEvents) != 0 {
					t.Errorf("missing request audits: %v", wantEvents)
				}
				if bans := rt.Fusion().Bans(); len(bans) != 0 {
					t.Errorf("hex transform fixture created IP bans: %+v", bans)
				}
			})
		}
	}
}
