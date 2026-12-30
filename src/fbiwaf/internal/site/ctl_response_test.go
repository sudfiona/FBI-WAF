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
	"fbiwaf/internal/fusion"
	"fbiwaf/internal/rules"
)

const ctlResponseBytes = "round57response\x00\xff business content"

// Both hops use real net/http transport. Response controls change the inspection
// view; allowed origin bytes, status and representation metadata stay intact.
func ctlResponseGateway(t *testing.T, text, body string, semantic, fused bool) (*Runtime, *httptest.Server, *atomic.Int32) {
	t.Helper()
	calls := new(atomic.Int32)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.Header().Set("ETag", `"round57-origin"`)
		w.Header().Set("Digest", "sha-256=round57-origin")
		w.Header().Set("X-Origin-URI", req.RequestURI)
		w.Header().Add("X-Origin-Multi", "first")
		w.Header().Add("X-Origin-Multi", "second")
		w.Header().Set("X-Response-Control", "keep")
		status := http.StatusOK
		if strings.Contains(req.URL.Path, "status") {
			status = http.StatusUnavailableForLegalReasons
		}
		if strings.Contains(req.URL.Path, "biz") {
			status = http.StatusUnprocessableEntity
		}
		if strings.Contains(req.URL.Path, "header") {
			w.Header().Set("X-Response-Control", "deny")
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(origin.Close)
	logger, err := audit.New(t.TempDir(), 1, 100, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logger.Close() })
	engine := rules.New(rules.Options{})
	engine.Load(map[string]string{"ctl-response.conf": text})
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
	rt := New(&config.Config{Mode: "block", Rules: config.RuleSet{Semantic: semantic, OutboundSemanticMinScore: 1}, Sites: []config.Site{{ID: "ctl-response", Name: "ctl-response", Domains: []string{"*"}, Upstream: origin.URL, Fusion: policy}}}, engine, logger)
	t.Cleanup(rt.Close)
	gateway := httptest.NewServer(rt)
	t.Cleanup(gateway.Close)
	gateway.Client().Timeout = 5 * time.Second
	return rt, gateway, calls
}

func ctlResponseExchange(t *testing.T, gateway *httptest.Server, calls *atomic.Int32, uri string, status int, body string, unchanged bool) int {
	t.Helper()
	before := calls.Load()
	req, err := http.NewRequest(http.MethodPost, gateway.URL+uri, strings.NewReader("round57request"))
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
	if readErr != nil || resp.StatusCode != status || calls.Load() != before+1 {
		t.Errorf("uri=%s status=%d want=%d origin=%d want=%d read=%v", uri, resp.StatusCode, status, calls.Load(), before+1, readErr)
	}
	if unchanged && (!bytes.Equal(got, []byte(body)) || resp.Header.Get("Content-Length") != strconv.Itoa(len(body)) || resp.Header.Get("Content-Type") != "text/plain; charset=utf-8" || resp.Header.Get("ETag") != `"round57-origin"` || resp.Header.Get("Digest") != "sha-256=round57-origin" || resp.Header.Get("X-Origin-URI") != uri || strings.Join(resp.Header.Values("X-Origin-Multi"), ",") != "first,second") {
		t.Errorf("uri=%s allowed representation changed: bytes_equal=%t headers=%v", uri, bytes.Equal(got, []byte(body)), resp.Header)
	}
	return resp.StatusCode
}

type ctlResponseAuditWant struct {
	status, score int
	rule          string
}

func ctlResponseAudits(t *testing.T, rt *Runtime, gateway *httptest.Server, want map[string]ctlResponseAuditWant) {
	t.Helper()
	gateway.Close() // Drain finish()/response-deny audit before examining effects.
	events := rt.Log().Recent(100)
	if len(events) != len(want) {
		t.Errorf("request audit count=%d want=%d", len(events), len(want))
	}
	seen := map[string]bool{}
	for _, ev := range events {
		w, ok := want[ev.URI]
		if !ok || seen[ev.URI] || ev.Status != w.status || ev.Score != w.score || ev.RuleID != w.rule || ev.ScoreOnly {
			t.Errorf("audit identity/status/score: %+v want=%+v known=%t duplicate=%t", ev, w, ok, seen[ev.URI])
		}
		seen[ev.URI] = true
	}
	if len(rt.Fusion().Bans()) != 0 {
		t.Error("response fixture created IP ban")
	}
}

func TestCtlResponseBodyAccessLegacyGatewayVisibility(t *testing.T) {
	requests, blocked := 0, 0
	defer func() { t.Logf("response visibility real_HTTP_POST=%d actual_403=%d", requests, blocked) }()
	for _, variable := range []string{"RESPONSE_BODY", "RESPONSE_BODY_LENGTH", "&RESPONSE_BODY", "&RESPONSE_BODY_LENGTH"} {
		for _, spelling := range []struct{ off, on string }{{"Off", "On"}, {"0", "1"}} {
			t.Run(variable+"/"+spelling.off+"_"+spelling.on, func(t *testing.T) {
				operator := "@gt 0"
				if variable == "RESPONSE_BODY" {
					operator = "@contains round57response"
				}
				countVar := "&" + strings.TrimPrefix(variable, "&")
				text := fmt.Sprintf(`SecRule %s "@streq never-match-round57" "id:918570,phase:3,pass,noscore,t:none"`, variable) + "\n" +
					fmt.Sprintf(`SecRule REQUEST_URI "@beginsWith /off" "id:918571,phase:3,pass,noscore,ctl:responseBodyAccess=%s"`, spelling.off) + "\n" +
					// Prewarm the hidden view before a later independent root restores On.
					fmt.Sprintf(`SecRule %s "@streq never-match-round57" "id:918577,phase:3,pass,noscore,t:none"`, variable) + "\n" +
					fmt.Sprintf(`SecRule REQUEST_URI "@beginsWith /off-restore" "id:918572,phase:3,pass,noscore,ctl:responseBodyAccess=%s"`, spelling.on) + "\n" +
					fmt.Sprintf(`SecRule %s "%s" "id:918573,phase:4,deny,status:403,severity:'CRITICAL',t:none"`, variable, operator) + "\n" +
					fmt.Sprintf(`SecRule %s "@eq 0" "id:918574,phase:4,pass,noscore,t:none"`, countVar) + "\n" +
					`SecRule RESPONSE_STATUS "@streq 451" "id:918575,phase:4,deny,status:403,severity:'CRITICAL',t:none"` + "\n" +
					`SecRule RESPONSE_HEADERS:X-Response-Control "@streq deny" "id:918576,phase:4,deny,status:403,severity:'CRITICAL',t:none"` + "\n" +
					`SecRule REQUEST_URI "@streq /off-request" "id:918578,phase:4,chain,deny,status:403,severity:'CRITICAL'"` + "\n" +
					`SecRule REQUEST_BODY "@streq round57request" "t:none"`
				rt, gateway, calls := ctlResponseGateway(t, text, ctlResponseBytes, false, false)
				want := map[string]ctlResponseAuditWant{}
				for _, step := range []struct {
					uri  string
					want ctlResponseAuditWant
				}{
					{"/visible-before", ctlResponseAuditWant{403, 5, "918573"}},
					{"/off", ctlResponseAuditWant{200, 0, "918574"}},
					{"/visible-after", ctlResponseAuditWant{403, 5, "918573"}},
					{"/off-restore", ctlResponseAuditWant{403, 5, "918573"}},
					{"/off-again", ctlResponseAuditWant{200, 0, "918574"}},
					{"/off-status", ctlResponseAuditWant{403, 5, "918575"}},
					{"/off-header", ctlResponseAuditWant{403, 5, "918576"}},
					{"/off-biz", ctlResponseAuditWant{422, 0, "918574"}},
					{"/off-request", ctlResponseAuditWant{403, 5, "918578"}},
				} {
					want[step.uri] = step.want
					requests++
					if ctlResponseExchange(t, gateway, calls, step.uri, step.want.status, ctlResponseBytes, step.want.status != 403) == 403 {
						blocked++
					}
				}
				ctlResponseAudits(t, rt, gateway, want)
			})
		}
	}
}

func TestCtlResponseBodyAccessLegacyLateResponse(t *testing.T) {
	requests, blocked := 0, 0
	defer func() { t.Logf("response latearrival real_HTTP_POST=%d actual_403=%d", requests, blocked) }()
	for _, tc := range []struct{ variable, operator string }{
		{"RESPONSE_BODY", "@contains round57response"},
		{"RESPONSE_BODY_LENGTH", "@gt 0"},
		{"&RESPONSE_BODY", "@eq 1"},
		{"&RESPONSE_BODY_LENGTH", "@eq 1"},
		{"RESPONSE_STATUS", "@eq 200"},
		{"RESPONSE_CONTENT_TYPE", "@contains text/plain"},
		{"RESPONSE_HEADERS:X-Response-Control", "@streq keep"},
		{"RESPONSE_HEADERS_NAMES", "@contains X-Response-Control"},
	} {
		for _, phase := range []int{3, 4} {
			t.Run(fmt.Sprintf("%s/phase_%d", tc.variable, phase), func(t *testing.T) {
				text := fmt.Sprintf(`SecRule %s "@streq never-match-round57" "id:918580,phase:2,pass,noscore,t:none"`+"\n"+`SecRule %s "%s" "id:918581,phase:%d,deny,status:403,severity:'CRITICAL',t:none"`, tc.variable, tc.variable, tc.operator, phase)
				rt, gateway, calls := ctlResponseGateway(t, text, ctlResponseBytes, false, false)
				want := map[string]ctlResponseAuditWant{}
				for _, uri := range []string{"/first", "/next-transaction"} {
					want[uri] = ctlResponseAuditWant{403, 5, "918581"}
					requests++
					if ctlResponseExchange(t, gateway, calls, uri, 403, "", false) == 403 {
						blocked++
					}
				}
				ctlResponseAudits(t, rt, gateway, want)
			})
		}
	}
}

func TestCtlResponseBodyAccessLegacySemanticRestore(t *testing.T) {
	const body = "UNION/**/SELECT/**/password/**/FROM/**/users"
	text := `SecRule REQUEST_URI "@beginsWith /off" "id:918590,phase:3,pass,noscore,ctl:responseBodyAccess=Off"` + "\n" +
		`SecRule REQUEST_URI "@beginsWith /off-restore" "id:918591,phase:4,pass,noscore,ctl:responseBodyAccess=On"`
	rt, gateway, calls := ctlResponseGateway(t, text, body, true, false)
	want := map[string]ctlResponseAuditWant{}
	blocked := 0
	for _, uri := range []string{"/visible-before", "/off", "/visible-after", "/off-restore", "/off-biz"} {
		// UNION SELECT plus SELECT FROM/keyword weights reach SQLi's cap of 10.
		w := ctlResponseAuditWant{403, 10, "semantic/sqli"}
		if uri == "/off" {
			w = ctlResponseAuditWant{200, 0, "918590"}
		}
		if uri == "/off-biz" {
			w = ctlResponseAuditWant{422, 0, "918590"}
		}
		want[uri] = w
		if ctlResponseExchange(t, gateway, calls, uri, w.status, body, w.status != 403) == 403 {
			blocked++
		}
	}
	ctlResponseAudits(t, rt, gateway, want)
	t.Logf("response semantic real_HTTP_POST=%d actual_403=%d origin_calls=%d", len(want), blocked, calls.Load())
}

func TestCtlResponseBodyAccessIndependentFusionScan(t *testing.T) {
	// Fusion gateway does not run phase-3/4 rule evaluation. Its independent
	// scanner masks synthetic candidates and records evidence; it does not deny.
	const body = "synthetic 13900000000 candidate"
	const masked = "synthetic 139****0000 candidate"
	text := `SecRule REQUEST_URI "@beginsWith /off" "id:918595,phase:1,pass,noscore,ctl:responseBodyAccess=Off"` + "\n" +
		`SecRule REQUEST_URI "@beginsWith /off-restore" "id:918596,phase:2,pass,noscore,ctl:responseBodyAccess=On"`
	rt, gateway, calls := ctlResponseGateway(t, text, body, false, true)
	want := map[string]ctlResponseAuditWant{}
	maskedCount, blocked := 0, 0
	for _, uri := range []string{"/visible-before", "/off", "/visible-after", "/off-restore", "/off-biz"} {
		status, rule := 200, ""
		if uri == "/off" || uri == "/off-biz" {
			rule = "918595"
		}
		if uri == "/off-restore" {
			rule = "918596"
		}
		if uri == "/off-biz" {
			status = 422
		}
		want[uri] = ctlResponseAuditWant{status, 0, rule}
		before := calls.Load()
		resp, err := gateway.Client().Get(gateway.URL + uri)
		if err != nil {
			t.Fatal(err)
		}
		got, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if string(got) == masked {
			maskedCount++
		}
		if resp.StatusCode == 403 {
			blocked++
		}
		if readErr != nil || resp.StatusCode != status || calls.Load() != before+1 || string(got) != masked || resp.Header.Get("ETag") != "" || resp.Header.Get("Digest") != "" || resp.Header.Get("Content-Length") != strconv.Itoa(len(masked)) || resp.Header.Get("X-Origin-URI") != uri {
			t.Errorf("fusion scan uri=%s status=%d masked=%t calls=%d headers=%v err=%v", uri, resp.StatusCode, string(got) == masked, calls.Load(), resp.Header, readErr)
		}
	}
	ctlResponseAudits(t, rt, gateway, want)
	alerts := rt.Fusion().Alerts()
	if len(alerts) != 5 {
		t.Fatalf("fusion response alerts=%d want=5", len(alerts))
	}
	seen := map[string]bool{}
	for _, alert := range alerts {
		if alert.Verdict != fusion.Allow || alert.Score != 0 || len(alert.Evidences) != 1 || alert.TraceID == "" || seen[alert.TraceID] {
			t.Errorf("independent scan alert changed: %+v", alert)
		}
		seen[alert.TraceID] = true
		for _, ev := range alert.Evidences {
			if ev.Source != fusion.ModuleResponseScan || ev.AttackType != "sensitive_leak" || ev.Reason != "phone candidate detected" || ev.Confidence != .8 || ev.PayloadSnippet != "" {
				t.Errorf("independent scan evidence changed: %+v", ev)
			}
		}
	}
	t.Logf("independent fusion response real_HTTP_GET=%d actual_403=%d masked=%d response_alerts=%d", len(want), blocked, maskedCount, len(alerts))
}
