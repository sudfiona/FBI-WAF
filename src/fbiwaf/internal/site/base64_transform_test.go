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

func TestBase64TransformGateway(t *testing.T) {
	// ModSecurity src/utils/base64.cc decode_forgiven_engine consumes sextets
	// continuously across skipped bytes and padding; hexEncode exposes full bytes.
	for _, fixture := range []struct {
		name, transform, input, target string
		match                          bool
	}{
		{"ext_decorated_private", "base64DecodeExt", "cH!JpdmF0ZQ==", "private", true},
		{"ext_standard_padded", "base64DecodeExt", "cHJpdmF0ZQ==", "private", true},
		{"ext_standard_unpadded", "base64DecodeExt", "cHJpdmF0ZQ", "private", true},
		{"ext_whitespace_skipped", "base64DecodeExt", "cH \tJp\r\ndmF0ZQ==", "private", true},
		{"ext_raw_bytes_skipped", "base64DecodeExt", "cH\xffJp\x00dm\x80F0ZQ==", "private", true},
		{"ext_mixed_alphabets", "base64DecodeExt,t:hexEncode", "+/-_", "fbffbf", true},
		{"ext_url_alphabet", "base64DecodeExt,t:hexEncode", "-_8", "fbff", true},
		{"ext_binary_output", "base64DecodeExt,t:hexEncode", "AP+A", "00ff80", true},
		{"ext_partial_sextet_discarded", "base64DecodeExt,t:hexEncode", "YQZ", "6106", true},
		{"ext_final_single_sextet_discarded", "base64DecodeExt", "YWJjZ", "abc", true},
		{"ext_malformed_empty", "base64DecodeExt", "!@#$", "", true},
		{"ext_padding_only_empty", "base64DecodeExt", "====", "", true},
		{"ext_one_sextet_empty", "base64DecodeExt", "A", "", true},
		{"ext_invalid_padding_empty", "base64DecodeExt", "A==B", "", true},
		// Upstream compares the final mapped sextet to '=' (61); '9' maps to 61.
		{"ext_terminal_nine_empty", "base64DecodeExt", "AAAA9", "", true},
		{"ext_terminal_nine_before_punctuation", "base64DecodeExt,t:hexEncode", "AAAA9!", "000000", true},
		{"ext_terminal_eight_discards_sextet", "base64DecodeExt,t:hexEncode", "AAAA8", "000000", true},
		{"ext_padding_does_not_segment", "base64DecodeExt,t:hexEncode", "YQ=Yg", "610620", true},
		{"ext_repeated_padding_does_not_segment", "base64DecodeExt,t:hexEncode", "YQ==Yg==", "610620", true},
		{"ext_padding_not_segmented_ab", "base64DecodeExt", "YQ=Yg", "ab", false},
		{"ext_single_pass_literal", "base64DecodeExt", "Y0hKcGRtRjBaUT09", "cHJpdmF0ZQ==", true},
		{"ext_no_recursive_private", "base64DecodeExt", "Y0hKcGRtRjBaUT09", "private", false},
		{"ext_explicit_second_decode", "base64DecodeExt,t:base64DecodeExt", "Y0hKcGRtRjBaUT09", "private", true},
		{"ordinary_decorated_unchanged", "base64Decode", "cH!JpdmF0ZQ==", "cH!JpdmF0ZQ==", true},
		{"ordinary_decorated_not_private", "base64Decode", "cH!JpdmF0ZQ==", "private", false},
		{"ordinary_standard_private", "base64Decode", "cHJpdmF0ZQ==", "private", true},
		{"encode_low_bytes_roundtrip", "base64Encode,t:base64DecodeExt,t:hexEncode", "\x00\x01\x0f", "00010f", true},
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
					_, _ = io.WriteString(w, r.Proto+"\n"+r.RequestURI+"\n"+string(body))
				}))
				t.Cleanup(origin.Close)
				logger, err := audit.New(t.TempDir(), 1, 100, false)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = logger.Close() })
				body := fmt.Sprintf(`SecRule ARGS:token "@streq %s" "id:918110,phase:2,t:none,t:%s,deny,status:403,log,msg:'base64 transform gateway fixture',severity:'CRITICAL'"`, fixture.target, fixture.transform)
				engine := rules.New(rules.Options{})
				engine.Load(map[string]string{"base64-transform.conf": body})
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
				rt := New(&config.Config{Mode: "block", Sites: []config.Site{{ID: "base64-transform", Domains: []string{"*"}, Upstream: origin.URL, Fusion: policy}}}, engine, logger)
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
					if !form && strings.ContainsAny(fixture.input, "\x00\x01\x0f\t\r\n\x80\xff") {
						continue
					}
					for i, tc := range []struct {
						name, value string
						block       bool
					}{{"near_miss", "different", false}, {"transformed", fixture.input, fixture.match}, {"after_hit_near_miss", "different", false}} {
						// Escape the transport layer so ARGS receives the exact binary/text input.
						token := "token=" + url.QueryEscape(tc.value)
						uri := fmt.Sprintf("/base64-transform//wire/%%2e/%t/%d?keep=%%2f+%%20", form, i)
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
						if !tc.block && resp.StatusCode == http.StatusOK && string(got) != "HTTP/1.1\n"+uri+"\n"+wireBody {
							t.Errorf("form=%t %s: forwarded request=%q want unchanged %q", form, tc.name, got, "HTTP/1.1\n"+uri+"\n"+wireBody)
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
						if event.RuleID != "918110" || event.ScoreOnly || event.Findings != 1 || event.Status != 403 || (event.Action != "deny" && event.Action != "block") {
							t.Errorf("base64 match lost deny rule identity: %+v", event)
						}
					} else if event.RuleID != "" || event.Findings != 0 || event.Score != 0 || event.Status != 200 || event.Action != "pass" {
						t.Errorf("nonmatching base64 gained detection effects: %+v", event)
					}
				}
				if len(wantEvents) != 0 {
					t.Errorf("missing request audits: %v", wantEvents)
				}
				if bans := rt.Fusion().Bans(); len(bans) != 0 {
					t.Errorf("base64 transform fixture created IP bans: %+v", bans)
				}
			})
		}
	}
}
