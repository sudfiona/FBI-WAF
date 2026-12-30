package feedhub

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestFeedHubSyncTranslateAndAutoMerge(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/feodo", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("# Feodo C2\n198.51.100.99\n"))
	})
	mux.HandleFunc("/drop", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("; Spamhaus DROP\n203.0.113.0/24 ; SBL123\n"))
	})
	mux.HandleFunc("/urlhaus", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("# URLhaus\nhttp://malware.evil.test/dropper.exe\n"))
	})
	mux.HandleFunc("/et", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("alert http any any -> any any (msg:\"ET CVE-2024-9999\"; content:\"/wp-evil-backdoor\"; http_uri; sid:2099999;)\n"))
	})
	mux.HandleFunc("/kev", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"vulnerabilities":[{"cveID":"CVE-2024-0001"},{"cveID":"CVE-2024-0002"}]}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	hub := NewHub(t.TempDir(), srv.Client())
	defer hub.Close()
	hub.SetSources([]FeedSource{
		{ID: "feodo", Name: "Feodo", Kind: "ip_set", URL: srv.URL + "/feodo", Enabled: true, IntervalMin: 60},
		{ID: "drop", Name: "DROP", Kind: "cidr_set", URL: srv.URL + "/drop", Enabled: true, IntervalMin: 60},
		{ID: "urlhaus", Name: "URLhaus", Kind: "url_set", URL: srv.URL + "/urlhaus", Enabled: true, IntervalMin: 60},
		{ID: "et", Name: "ET Open", Kind: "suricata_http", URL: srv.URL + "/et", Enabled: true, IntervalMin: 60},
		{ID: "kev", Name: "CISA KEV", Kind: "cisa_kev", URL: srv.URL + "/kev", Enabled: true, IntervalMin: 60},
	})
	hub.UpdateConfig(Config{AutoUpdate: true, MergeAction: "block"}, nil)

	if n := hub.SyncAll(context.Background()); n != 5 {
		t.Fatalf("expected 5 feeds synced, got %d", n)
	}
	sum := hub.Summary()
	if sum.MergedIPs != 1 || sum.MergedCIDRs != 1 || sum.MergedURLHosts != 1 || sum.MergedSignatures != 1 || sum.KEVCount != 2 {
		t.Fatalf("unexpected merged summary: %+v", sum)
	}

	// Verify merged IP, CIDR, Host, and translated ET Open HTTP rule matching!
	if ok, act, fid, _ := hub.MatchThreat(netip.MustParseAddr("198.51.100.99"), "", "/"); !ok || act != "block" || fid != "feodo" {
		t.Fatalf("expected feodo IP match")
	}
	if ok, act, fid, _ := hub.MatchThreat(netip.MustParseAddr("203.0.113.42"), "", "/"); !ok || act != "block" || fid != "drop" {
		t.Fatalf("expected spamhaus CIDR match")
	}
	if ok, act, fid, _ := hub.MatchThreat(netip.Addr{}, "malware.evil.test", "/"); !ok || act != "block" || fid != "urlhaus" {
		t.Fatalf("expected urlhaus host match")
	}
	if ok, act, fid, _ := hub.MatchThreat(netip.Addr{}, "ok.test", "/wp-evil-backdoor?a=1"); !ok || act != "block" || fid != "et" {
		t.Fatalf("expected translated ET Open rule match")
	}
	if ok, act, fid, _ := hub.MatchIPThreat(netip.MustParseAddr("198.51.100.99")); !ok || act != "block" || fid != "feodo" {
		t.Fatalf("expected MatchIPThreat feodo match")
	}
	if ok, _, _, _ := hub.MatchIPThreat(netip.MustParseAddr("203.0.113.42")); !ok {
		t.Fatalf("expected MatchIPThreat drop CIDR match")
	}
	if ok, _, _, _ := hub.MatchIPThreat(netip.MustParseAddr("198.51.100.1")); ok {
		t.Fatalf("unexpected MatchIPThreat match for clean IP")
	}
}

func TestTranslateSuricataHTTPNoGenericPrefixFalsePositives(t *testing.T) {
	raw := strings.Join([]string{
		// Real ET Open rules whose first content is "/api/v", "/api/v1/", or "/console/" alongside header/pcre conditions:
		`alert http any any -> $HOME_NET any (msg:"ET FortiWeb SQLi"; flow:established,to_server; http.uri; content:"/api/v"; startswith; content:"/fabric/widget/"; http.header; content:"Authorization|3a 20|Bearer|20|"; pcre:"/^.*?\x27/R"; sid:2063427;)`,
		`alert http any any -> $HOME_NET any (msg:"ET FortiClient EMS SQLi"; flow:established,to_server; http.uri; content:"/api/v1/"; startswith; pcre:"/^auth/R"; http.header; content:"Site|3a 20|"; sid:2068447;)`,
		`alert http any any -> $HOME_NET any (msg:"ET WebLogic Traversal"; flow:established,to_server; http.uri; content:"/console/"; pcre:"/\.\.\//R"; content:"console.portal"; sid:2072573;)`,
		// URI-only multi-condition rule: should require ALL needles, not just "/modules.php?"
		`alert http any any -> $HTTP_SERVERS any (msg:"ET Modules SQLi"; flow:established,to_server; http.uri; content:"/modules.php?"; content:"union"; content:"select"; sid:2099001;)`,
		// Single short generic token (< 8 chars) should be skipped
		`alert http any any -> $HTTP_SERVERS any (msg:"ET Short Token"; http.uri; content:"python"; sid:2099002;)`,
	}, "\n")

	sigs, trans, _ := translateSuricataHTTP("et-open-http", raw)
	if trans != 1 || len(sigs) != 1 {
		t.Fatalf("expected exactly 1 safe URI-only translated signature, got trans=%d len=%d sigs=%+v", trans, len(sigs), sigs)
	}
	for _, safeURI := range []string{"/api/v1/auth/me", "/api/v1/overview", "/console/app.js", "/modules.php?name=news", "/python-docs"} {
		if sigMatchesURI(sigs[0], strings.ToLower(safeURI)) {
			t.Fatalf("false positive on safe URI %q with sig %+v", safeURI, sigs[0])
		}
	}
	if !sigMatchesURI(sigs[0], strings.ToLower("/modules.php?name=1+UNION+SELECT+1")) {
		t.Fatalf("expected multi-needle URI exploit to match sig %+v", sigs[0])
	}
}
