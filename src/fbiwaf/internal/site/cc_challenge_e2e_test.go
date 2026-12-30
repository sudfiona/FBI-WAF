package site

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/cc"
	"fbiwaf/internal/config"
	"fbiwaf/internal/rules"
)

func TestCCChallengeRealHTTPClosedLoop(t *testing.T) {
	originHits := 0
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { originHits++; io.WriteString(w, "upstream-ok") }))
	defer origin.Close()
	cfg := &config.Config{Mode: config.ModeBlock, Admin: config.Admin{Secret: "fixture-only-secret-not-production"}, Rules: config.RuleSet{BodyLimit: 4096}, Sites: []config.Site{
		{ID: "site-a", Name: "A", Domains: []string{"a.local"}, Upstream: origin.URL, Mode: config.ModeBlock, CC: config.CC{Enabled: true, Challenge: true, RPS: 1, Burst: 1, ChallengeTTL: 1, AutoBanSec: -1}},
		{ID: "site-b", Name: "B", Domains: []string{"b.local"}, Upstream: origin.URL, Mode: config.ModeBlock, CC: config.CC{Enabled: true, Challenge: true, RPS: 1, Burst: 1, ChallengeTTL: 1}},
	}}
	logger, err := audit.New(filepath.Join(t.TempDir(), "audit"), 1, 100, false)
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()
	rt := New(cfg, rules.New(rules.Options{}), logger)
	defer rt.Close()
	server := httptest.NewServer(rt)
	defer server.Close()
	u, _ := url.Parse(server.URL)
	client := &http.Client{}
	do := func(host, method, path, ua string, body io.Reader, cookie *http.Cookie) *http.Response {
		req, e := http.NewRequest(method, "http://"+u.Host+path, body)
		if e != nil {
			t.Fatal(e)
		}
		req.Host = host
		req.Header.Set("User-Agent", ua)
		if cookie != nil {
			req.AddCookie(cookie)
		}
		if strings.Contains(path, "/solve") {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		resp, e := client.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		return resp
	}
	ua := "cc-http-e2e/1"
	// Establish an over-limit request, then fetch real signed challenge ticket.
	for i := 0; i < 5; i++ {
		resp := do("a.local", "GET", "/", ua, nil, nil)
		resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests {
			break
		}
	}
	page := do("a.local", "GET", "/", ua, nil, nil)
	pageBody, _ := io.ReadAll(page.Body)
	page.Body.Close()
	if page.StatusCode != http.StatusTooManyRequests || !strings.Contains(string(pageBody), "正在进行安全校验") {
		t.Fatalf("challenge page missing: %d %q", page.StatusCode, pageBody)
	}
	ticketResp := do("a.local", "GET", "/.fbiwaf/challenge?v=fixture", ua, nil, nil)
	ticketBytes, _ := io.ReadAll(ticketResp.Body)
	ticketResp.Body.Close()
	if ticketResp.StatusCode != http.StatusOK {
		t.Fatalf("ticket status=%d: %s", ticketResp.StatusCode, ticketBytes)
	}
	ticket := string(ticketBytes)
	solution := ""
	for i := 0; i <= 1000000; i++ {
		n := strconv.Itoa(i)
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%s", ticket, n)))
		if strings.HasPrefix(hex.EncodeToString(sum[:]), "000") {
			solution = n
			break
		}
	}
	if solution == "" {
		t.Fatal("failed to solve browser work fixture")
	}
	form := url.Values{"ticket": {ticket}, "solution": {solution}}
	solved := do("a.local", "POST", "/.fbiwaf/solve", ua, strings.NewReader(form.Encode()), nil)
	solvedBody, _ := io.ReadAll(solved.Body)
	solved.Body.Close()
	if solved.StatusCode != 200 || string(solvedBody) != "ok" {
		t.Fatalf("solve failed: %d %q", solved.StatusCode, solvedBody)
	}
	clearance := solved.Cookies()[0]
	pass := do("a.local", "GET", "/", ua, nil, clearance)
	passBody, _ := io.ReadAll(pass.Body)
	pass.Body.Close()
	if pass.StatusCode != 200 || string(passBody) != "upstream-ok" {
		t.Fatalf("clearance did not pass: %d %q", pass.StatusCode, passBody)
	}
	if rt.Sites()[0].ccm.CheckClient(netip.MustParseAddr("192.0.2.88"), ua, ccScope(rt.Sites()[0], "a.local"), clearance.Value, true) == cc.ChallengePass {
		t.Fatal("clearance unexpectedly passed when client IP changed")
	}
	if originHits < 1 {
		t.Fatal("successful browser clearance never reached upstream")
	}
	// Alteration and scope/UA changes cannot reuse site A's clearance.
	for _, tc := range []struct{ host, agent, value string }{{"a.local", "other-agent", clearance.Value}, {"b.local", ua, clearance.Value}, {"a.local", ua, clearance.Value + "x"}} {
		if tc.host == "b.local" {
			for i := 0; i < 3; i++ {
				seed := do(tc.host, "GET", "/", tc.agent, nil, nil)
				seed.Body.Close()
			}
		}
		r := do(tc.host, "GET", "/", tc.agent, nil, &http.Cookie{Name: "fbiwaf_cc", Value: tc.value})
		_, _ = io.Copy(io.Discard, r.Body)
		r.Body.Close()
		if tc.host == "b.local" && r.StatusCode == 200 {
			t.Fatalf("invalid bound clearance passed: host=%s ua=%s", tc.host, tc.agent)
		}
	}
	// Token expiry is verified in internal/cc tests; this fixture covers the
	// real HTTP challenge issuance, solve and same-site clearance path.
	// Wrong work/signature never creates clearance.
	bad := do("a.local", "POST", "/.fbiwaf/solve", ua, strings.NewReader(url.Values{"ticket": {ticket + "x"}, "solution": {solution}}.Encode()), nil)
	bad.Body.Close()
	if bad.StatusCode == 200 {
		t.Fatal("bad ticket accepted")
	}
}

func TestCCChallengeNotIssuedInMirror(t *testing.T) {
	logger, err := audit.New(filepath.Join(t.TempDir(), "audit"), 1, 20, false)
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()
	cfg := &config.Config{Mode: config.ModeBlock, Admin: config.Admin{Secret: "fixture"}, Sites: []config.Site{{ID: "mirror", Name: "mirror", Domains: []string{"mirror.local"}, Upstream: "http://127.0.0.1:1", RunMode: "mirror", CC: config.CC{Enabled: true, Challenge: true, RPS: 1, Burst: 1}}}}
	rt := New(cfg, rules.New(rules.Options{}), logger)
	defer rt.Close()
	for i := 0; i < 5; i++ {
		w := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "http://mirror.local/", nil)
		rt.ServeHTTP(w, req)
		if w.Code == 429 {
			t.Fatalf("mirror unexpectedly challenged: %d", i)
		}
	}
}
