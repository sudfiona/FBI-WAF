package site

import (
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
	"fbiwaf/internal/fusion"
	"fbiwaf/internal/rules"
)

const defaultActionOriginBody = "round66 business response\x00\xff"

// Both network hops are real HTTP. Allowed responses retain the origin's
// representation, including business errors, while inbound denies skip origin.
func defaultActionGateway(t *testing.T, text string, fused bool) (*Runtime, *httptest.Server, *atomic.Int32) {
	t.Helper()
	calls := new(atomic.Int32)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		requestBody, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Length", strconv.Itoa(len(defaultActionOriginBody)))
		w.Header().Set("ETag", `"round66-origin"`)
		w.Header().Set("Digest", "sha-256=round66-origin")
		w.Header().Set("X-Origin-URI", r.RequestURI)
		w.Header().Set("X-Origin-Request", string(requestBody))
		w.Header().Set("X-Default-Action", r.Header.Get("X-Default-Action"))
		w.Header().Add("X-Origin-Multi", "first")
		w.Header().Add("X-Origin-Multi", "second")
		status := http.StatusOK
		if strings.Contains(r.URL.Path, "biz") {
			status = http.StatusUnprocessableEntity
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, defaultActionOriginBody)
	}))
	t.Cleanup(origin.Close)
	logger, err := audit.New(t.TempDir(), 1, 100, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logger.Close() })
	engine := rules.New(rules.Options{})
	engine.Load(map[string]string{"default-action.conf": text})
	if errs := engine.Stats().Errors; len(errs) != 0 {
		t.Fatal(errs)
	}
	var policy *fusion.Policy
	if fused {
		p := fusion.DefaultPolicy()
		p.EnableSemantic, p.EnableCMSHarden, p.EnableBotCC = false, false, false
		p.EnableRASP, p.EnableHIPS, p.AutoBanTTLSec = false, false, 0
		policy = &p
	}
	rt := New(&config.Config{Mode: "block", Sites: []config.Site{{ID: "default-action", Domains: []string{"*"}, Upstream: origin.URL, Fusion: policy}}}, engine, logger)
	t.Cleanup(rt.Close)
	gateway := httptest.NewServer(rt)
	t.Cleanup(gateway.Close)
	gateway.Client().Timeout = 5 * time.Second
	return rt, gateway, calls
}

type defaultActionWant struct {
	uri, header, rule string
	status, score     int
	findings          int
	reachesOrigin     bool
}

func defaultActionExchanges(t *testing.T, rt *Runtime, gateway *httptest.Server, calls *atomic.Int32, steps []defaultActionWant) {
	t.Helper()
	want := make(map[string]defaultActionWant)
	blocked := 0
	for _, step := range steps {
		want[step.uri] = step
		before := calls.Load()
		req, err := http.NewRequest(http.MethodPost, gateway.URL+step.uri, strings.NewReader("round66-request"))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set("Accept-Encoding", "identity")
		req.Header.Set("X-Default-Action", step.header)
		resp, err := gateway.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		got, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		wantCalls := before
		if step.reachesOrigin {
			wantCalls++
		}
		if readErr != nil || resp.StatusCode != step.status || calls.Load() != wantCalls {
			t.Errorf("uri=%s status=%d want=%d origin=%d want=%d read=%v", step.uri, resp.StatusCode, step.status, calls.Load(), wantCalls, readErr)
		}
		if step.status == 451 || step.status == 452 || step.status == 409 || step.status == 403 {
			blocked++
			if string(got) == defaultActionOriginBody {
				t.Errorf("uri=%s denied response leaked origin body", step.uri)
			}
		} else if string(got) != defaultActionOriginBody || resp.Header.Get("Content-Type") != "text/plain; charset=utf-8" || resp.Header.Get("Content-Length") != strconv.Itoa(len(defaultActionOriginBody)) || resp.Header.Get("ETag") != `"round66-origin"` || resp.Header.Get("Digest") != "sha-256=round66-origin" || resp.Header.Get("X-Origin-URI") != step.uri || resp.Header.Get("X-Origin-Request") != "round66-request" || strings.Join(resp.Header.Values("X-Origin-Multi"), ",") != "first,second" {
			t.Errorf("uri=%s allowed origin representation changed: body=%q headers=%v", step.uri, got, resp.Header)
		}
	}
	gateway.Close() // Wait for the handler's final audit write.
	events := rt.Log().Recent(100)
	if len(events) != len(want) {
		t.Errorf("audit count=%d want=%d", len(events), len(want))
	}
	for _, ev := range events {
		step, ok := want[ev.URI]
		if !ok {
			t.Errorf("unexpected/duplicate audit: %+v", ev)
			continue
		}
		delete(want, ev.URI)
		action := "pass"
		if step.status == 451 || step.status == 452 || step.status == 409 || step.status == 403 {
			action = "deny"
		}
		if ev.Status != step.status || ev.Score != step.score || ev.RuleID != step.rule || ev.Findings != step.findings || ev.ScoreOnly || ev.Action != action {
			t.Errorf("audit=%+v want=%+v", ev, step)
		}
	}
	if len(want) != 0 {
		t.Errorf("missing audits: %v", want)
	}
	if bans := rt.Fusion().Bans(); len(bans) != 0 {
		t.Errorf("fixture created IP bans: %+v", bans)
	}
	t.Logf("real_HTTP_POST=%d blocked=%d origin_calls=%d audits=%d", len(steps), blocked, calls.Load(), len(events))
}

func TestSecDefaultActionGatewayInbound(t *testing.T) {
	// Legacy preserves the declared HTTP status. Fusion consumes scored findings
	// and enforces its own 403 verdict; pass,noscore isolates decision override
	// from anomaly scoring in both modes.
	// Put phase 1 last: an omitted rule phase must still use phase-2 defaults.
	text := `SecDefaultAction "phase:2,deny,status:451,t:uppercase,log"
SecDefaultAction "phase:1,deny,status:452,t:lowercase,log"
SecRule REQUEST_HEADERS:X-Default-Action "@streq one" "id:918660,phase:1,severity:'CRITICAL'"
SecRule ARGS:token "@streq TWO" "id:918661,severity:'CRITICAL'"
SecRule ARGS:pass "@streq YES" "id:918662,pass,noscore"`
	for _, fused := range []bool{false, true} {
		t.Run(fmt.Sprintf("fusion_%t", fused), func(t *testing.T) {
			rt, gateway, calls := defaultActionGateway(t, text, fused)
			phase1, phase2 := 452, 451
			if fused {
				phase1, phase2 = 403, 403
			}
			defaultActionExchanges(t, rt, gateway, calls, []defaultActionWant{
				{uri: "/before?token=miss", status: 200, reachesOrigin: true},
				{uri: "/phase-one", header: "OnE", rule: "918660", status: phase1, score: 5, findings: 1},
				{uri: "/phase-two?token=two", rule: "918661", status: phase2, score: 5, findings: 1},
				{uri: "/biz-pass?pass=yes", rule: "918662", status: 422, findings: 1, reachesOrigin: true},
				{uri: "/biz-after?token=miss", status: 422, reachesOrigin: true},
			})
		})
	}
}

func TestSecDefaultActionGatewayTransformsAndChain(t *testing.T) {
	text := `SecDefaultAction "phase:2,deny,status:451,t:urlDecode,log"
SecRule ARGS:append "@streq private" "id:918663,t:lowercase,severity:'CRITICAL'"
SecRule ARGS:reset "@streq %50RIVATE" "id:918664,t:none,severity:'CRITICAL'"
SecRule ARGS:cancel "@streq PRIVATE" "id:918665,t:none,severity:'CRITICAL'"
SecRule ARGS:gate "@streq ready" "id:918666,pass,noscore,setvar:tx.leaked=1,ctl:ruleEngine=Off,chain"
SecRule ARGS:tail "@streq hit" "t:none"
SecRule TX:leaked "@eq 1" "id:918667,deny,status:409,severity:'CRITICAL',t:none"
SecRule ARGS:guard "@streq hit" "id:918668,deny,status:409,severity:'CRITICAL',t:none"`
	for _, fused := range []bool{false, true} {
		t.Run(fmt.Sprintf("fusion_%t", fused), func(t *testing.T) {
			rt, gateway, calls := defaultActionGateway(t, text, fused)
			deny, guard := 451, 409
			if fused {
				deny, guard = 403, 403
			}
			defaultActionExchanges(t, rt, gateway, calls, []defaultActionWant{
				{uri: "/append?append=%2550RIVATE", rule: "918663", status: deny, score: 5, findings: 1},
				{uri: "/reset?reset=%2550RIVATE", rule: "918664", status: deny, score: 5, findings: 1},
				{uri: "/biz-cancel?cancel=%2550RIVATE", status: 422, reachesOrigin: true},
				{uri: "/biz-failed?gate=ready&tail=miss", status: 422, reachesOrigin: true},
				{uri: "/failed-guard?gate=ready&tail=miss&guard=hit", rule: "918668", status: guard, score: 5, findings: 1},
				// A child must not inherit the default deny and defeat its starter's pass.
				{uri: "/biz-complete?gate=ready&tail=hit&guard=hit", rule: "918666", status: 422, findings: 1, reachesOrigin: true},
				{uri: "/after-complete?gate=ready&tail=miss&guard=hit", rule: "918668", status: guard, score: 5, findings: 1},
			})
		})
	}
}

func TestSecDefaultActionGatewayOutboundModes(t *testing.T) {
	text := `SecDefaultAction "phase:3,deny,status:451,log"
SecDefaultAction "phase:4,deny,status:452,log"
SecRule RESPONSE_HEADERS:X-Default-Action "@streq header" "id:918669,phase:3,severity:'CRITICAL'"
SecRule RESPONSE_BODY "@contains round66 business" "id:918670,phase:4,severity:'CRITICAL',chain"
SecRule REQUEST_HEADERS:X-Default-Action "@streq body" "t:none"`
	for _, fused := range []bool{false, true} {
		t.Run(fmt.Sprintf("fusion_%t", fused), func(t *testing.T) {
			rt, gateway, calls := defaultActionGateway(t, text, fused)
			steps := []defaultActionWant{
				{uri: "/biz-before", status: 422, reachesOrigin: true},
				{uri: "/biz-header", header: "header", rule: "918669", status: 451, score: 5, findings: 1, reachesOrigin: true},
				{uri: "/biz-body", header: "body", rule: "918670", status: 452, score: 5, findings: 1, reachesOrigin: true},
				{uri: "/biz-after", status: 422, reachesOrigin: true},
			}
			if fused {
				// The existing fusion gateway uses its independent response scanner;
				// phase-3/4 SecRules (and their defaults) execute only in legacy mode.
				for i := range steps {
					steps[i].status, steps[i].score, steps[i].findings, steps[i].rule = 422, 0, 0, ""
				}
			}
			defaultActionExchanges(t, rt, gateway, calls, steps)
		})
	}
}
