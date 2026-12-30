package site

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
	"fbiwaf/internal/rules"
)

type ruleSnapshotAuditWant struct {
	status, score, findings int
	rule, action, message   string
}

// The origin synchronously publishes a new engine state after inbound checking
// and before the gateway sees any response headers. No sleeps or scheduler race
// are needed: both hops use real HTTP, and only the next transaction may observe
// that publication. Exercise rules, options and disabled IDs independently so a
// stale field cannot accidentally hide another field's cross-phase regression.
func TestRuleSnapshotGatewayPinsStateUntilResponse(t *testing.T) {
	const body = "round65-response\x00\xff original business bytes"
	const semanticBody = "UNION/**/SELECT/**/password/**/FROM/**/users"
	deny := func(id string, phase int) string {
		return fmt.Sprintf(`SecRule RESPONSE_BODY "@contains round65-response" "id:%s,phase:%d,deny,status:403,severity:'CRITICAL',msg:'snapshot response rule',t:none"`, id, phase)
	}
	blocked := func(id string) ruleSnapshotAuditWant {
		return ruleSnapshotAuditWant{403, 5, 1, id, "deny", "snapshot response rule"}
	}
	allowed := ruleSnapshotAuditWant{status: 422, action: "pass"}
	scoredAllowed := ruleSnapshotAuditWant{422, 5, 1, "918654", "pass", "snapshot response score"}
	scoredBlocked := ruleSnapshotAuditWant{403, 5, 1, "918654", "deny", "snapshot response score"}
	semanticBlocked := ruleSnapshotAuditWant{403, 10, 1, "semantic/sqli", "deny", ""}
	baseOptions := rules.Options{InboundThreshold: 5, OutboundThreshold: 4, OutboundSemanticMinScore: 8}
	highThreshold := baseOptions
	highThreshold.OutboundThreshold = 6
	semanticOn := baseOptions
	semanticOn.Semantic = true
	semanticHighFloor := semanticOn
	semanticHighFloor.OutboundSemanticMinScore = 11

	for _, tc := range []struct {
		name, publication, oldRules, newRules, body string
		oldOptions, newOptions                      rules.Options
		oldDisabled, newDisabled                    []string
		first, next                                 ruleSnapshotAuditWant
	}{
		{"load_removes_phase3_rule", "load", deny("918650", 3), "", body, baseOptions, baseOptions, nil, nil, blocked("918650"), allowed},
		{"load_removes_phase4_rule", "load", deny("918651", 4), "", body, baseOptions, baseOptions, nil, nil, blocked("918651"), allowed},
		{"replace_adds_response_rule", "replace", "", deny("918652", 4), body, baseOptions, baseOptions, nil, nil, allowed, blocked("918652")},
		{"disable_response_rule", "disabled", deny("918653", 4), "", body, baseOptions, baseOptions, nil, []string{"918653"}, blocked("918653"), allowed},
		{"enable_response_rule", "disabled", deny("918653", 4), "", body, baseOptions, baseOptions, []string{"918653"}, nil, allowed, blocked("918653")},
		{"raise_outbound_threshold", "options", `SecRule RESPONSE_BODY "@contains round65-response" "id:918654,phase:4,pass,severity:'CRITICAL',msg:'snapshot response score',t:none"`, "", body, baseOptions, highThreshold, nil, nil, scoredBlocked, scoredAllowed},
		{"lower_outbound_threshold", "options", `SecRule RESPONSE_BODY "@contains round65-response" "id:918654,phase:4,pass,severity:'CRITICAL',msg:'snapshot response score',t:none"`, "", body, highThreshold, baseOptions, nil, nil, scoredAllowed, scoredBlocked},
		{"disable_response_semantic", "options", "", "", semanticBody, semanticOn, baseOptions, nil, nil, semanticBlocked, allowed},
		{"enable_response_semantic", "options", "", "", semanticBody, baseOptions, semanticOn, nil, nil, allowed, semanticBlocked},
		{"raise_outbound_semantic_floor", "options", "", "", semanticBody, semanticOn, semanticHighFloor, nil, nil, semanticBlocked, ruleSnapshotAuditWant{422, 10, 1, "", "pass", ""}},
		{"lower_outbound_semantic_floor", "options", "", "", semanticBody, semanticHighFloor, semanticOn, nil, nil, ruleSnapshotAuditWant{422, 10, 1, "", "pass", ""}, semanticBlocked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			engine := rules.New(rules.Options{})
			engine.Load(map[string]string{"snapshot-old.conf": tc.oldRules})
			if errs := engine.Stats().Errors; len(errs) != 0 {
				t.Fatal(errs)
			}
			candidate, err := rules.Compile(map[string]string{"snapshot-new.conf": tc.newRules})
			if err != nil {
				t.Fatal(err)
			}
			calls := new(atomic.Int32)
			published := make(chan struct{}, 1)
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if calls.Add(1) == 1 {
					switch tc.publication {
					case "load":
						engine.Load(map[string]string{"snapshot-new.conf": tc.newRules})
					case "replace":
						engine.Replace(candidate)
					case "options":
						engine.SetOptions(tc.newOptions)
					case "disabled":
						engine.SetDisabled(tc.newDisabled)
					}
					published <- struct{}{}
				}
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				w.Header().Set("Content-Length", strconv.Itoa(len(tc.body)))
				w.Header().Set("ETag", `"round65-origin"`)
				w.Header().Set("Digest", "sha-256=round65-origin")
				w.Header().Set("X-Origin-URI", req.RequestURI)
				w.WriteHeader(http.StatusUnprocessableEntity)
				_, _ = io.WriteString(w, tc.body)
			}))
			t.Cleanup(origin.Close)
			logger, err := audit.New(t.TempDir(), 1, 100, false)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = logger.Close() })
			rt := New(&config.Config{
				Mode:  "block",
				Sites: []config.Site{{ID: "snapshot", Name: "snapshot", Domains: []string{"*"}, Upstream: origin.URL}},
			}, engine, logger)
			t.Cleanup(rt.Close)
			// Runtime initialization applies configuration defaults. Publish the
			// scenario's starting options/disabled IDs before the first request.
			engine.SetOptions(tc.oldOptions)
			engine.SetDisabled(tc.oldDisabled)
			gateway := httptest.NewServer(rt)
			t.Cleanup(gateway.Close)
			gateway.Client().Timeout = 5 * time.Second
			want := map[string]ruleSnapshotAuditWant{"/first": tc.first, "/next": tc.next}
			traceIDs := map[string]string{}
			for _, uri := range []string{"/first", "/next"} {
				req, err := http.NewRequest(http.MethodPost, gateway.URL+uri, strings.NewReader("round65-request"))
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Content-Type", "application/octet-stream")
				req.Header.Set("Accept-Encoding", "identity")
				resp, err := gateway.Client().Do(req)
				if err != nil {
					t.Fatal(err)
				}
				got, readErr := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				w := want[uri]
				if readErr != nil || resp.StatusCode != w.status {
					t.Errorf("%s HTTP status=%d want=%d read=%v", uri, resp.StatusCode, w.status, readErr)
				}
				if w.status == 422 && (!bytes.Equal(got, []byte(tc.body)) || resp.Header.Get("Content-Type") != "text/plain; charset=utf-8" || resp.Header.Get("Content-Length") != strconv.Itoa(len(tc.body)) || resp.Header.Get("ETag") != `"round65-origin"` || resp.Header.Get("Digest") != "sha-256=round65-origin" || resp.Header.Get("X-Origin-URI") != uri) {
					t.Errorf("%s allowed origin representation changed: bytes_equal=%t headers=%v", uri, bytes.Equal(got, []byte(tc.body)), resp.Header)
				}
				if w.status == 403 && bytes.Equal(got, []byte(tc.body)) {
					t.Errorf("%s blocked response leaked origin body", uri)
				}
				traceIDs[uri] = resp.Header.Get("X-Trace-ID")
				t.Logf("%s status=%d want=%d bytes=%d trace=%s", uri, resp.StatusCode, w.status, len(got), traceIDs[uri])
			}
			gateway.Close() // Drain handler completion before reading its audit.
			select {
			case <-published:
			default:
				t.Error("origin did not publish the new state")
			}
			if calls.Load() != 2 {
				t.Errorf("origin calls=%d want=2", calls.Load())
			}
			if errs := engine.Stats().Errors; len(errs) != 0 {
				t.Errorf("published rule parse errors=%v", errs)
			}
			events := rt.Log().Recent(100)
			if len(events) != 2 {
				t.Errorf("request audit count=%d want=2", len(events))
			}
			seen := map[string]bool{}
			for _, ev := range events {
				w, ok := want[ev.URI]
				if !ok || seen[ev.URI] || ev.Status != w.status || ev.Score != w.score || ev.Findings != w.findings || ev.RuleID != w.rule || ev.Action != w.action || ev.ScoreOnly || ev.ID == "" || ev.ID != traceIDs[ev.URI] || ev.Kind != audit.KindRequest || (w.message != "" && !strings.Contains(ev.Msg, w.message)) {
					t.Errorf("audit identity/verdict=%+v want=%+v known=%t duplicate=%t", ev, w, ok, seen[ev.URI])
				}
				seen[ev.URI] = true
				t.Logf("audit %s action=%s status=%d score=%d findings=%d rule=%q", ev.URI, ev.Action, ev.Status, ev.Score, ev.Findings, ev.RuleID)
			}
		})
	}
}
