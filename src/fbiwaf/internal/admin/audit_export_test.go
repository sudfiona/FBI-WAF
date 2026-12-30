package admin

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/cc"
	"fbiwaf/internal/config"
	"fbiwaf/internal/rules"
)

const (
	exportTestUser = "admin"
	exportTestPass = "impl60-test-pass-2026"
	exportFrom     = "2026-12-01T00:00:00+08:00"
	exportTo       = "2026-12-15T00:00:00+08:00"
)

type exportTestRuntime struct {
	cfg *config.Config
	lg  *audit.Logger
}

func (e *exportTestRuntime) Reload(*config.Config)               {}
func (e *exportTestRuntime) Config() *config.Config              { return e.cfg }
func (e *exportTestRuntime) Engine() *rules.Engine               { return nil }
func (e *exportTestRuntime) Log() *audit.Logger                  { return e.lg }
func (e *exportTestRuntime) CCStats() (int64, int64, int64, int) { return 0, 0, 0, 0 }
func (e *exportTestRuntime) BanIP(string, int) error             { return nil }
func (e *exportTestRuntime) CCBans() []cc.BanInfo                { return nil }
func (e *exportTestRuntime) Unban(string) bool                   { return false }

// seedExportAudit writes two sites and an out-of-window record directly into
// the audit directory the logger reads from.
func seedExportAudit(t *testing.T, dir string) {
	t.Helper()
	cst := time.FixedZone("CST", 8*3600)
	at := func(day, hour int) time.Time {
		return time.Date(2026, 12, day, hour, 0, 0, 0, cst)
	}
	events := []audit.Event{
		{Time: at(1, 0), ID: "e1", Site: "demo", ClientIP: "203.0.113.7", Method: "GET", URI: "/login", Status: 403, Action: "deny", RuleID: "942100"},
		{Time: at(2, 8), ID: "e2", Site: "demo", ClientIP: "203.0.113.7", Method: "GET", URI: "/search", Status: 403, Action: "deny", RuleID: "942100"},
		{Time: at(3, 9), ID: "e3", Site: "demo", ClientIP: "192.0.2.55", Method: "GET", URI: "/", Status: 200, Action: "pass"},
		{Time: at(4, 9), ID: "e4", Site: "shop", ClientIP: "198.51.100.20", Method: "GET", URI: "/admin", Status: 403, Action: "deny", RuleID: audit.ScoreOnlyRuleID, ScoreOnly: true},
		{Time: at(20, 9), ID: "e5", Site: "demo", ClientIP: "203.0.113.7", Method: "GET", URI: "/late", Status: 403, Action: "deny", RuleID: "942100"},
	}
	var sb strings.Builder
	for _, ev := range events {
		b, err := json.Marshal(ev)
		if err != nil {
			t.Fatal(err)
		}
		sb.Write(b)
		sb.WriteByte('\n')
	}
	if err := os.WriteFile(filepath.Join(dir, "audit-2026-12-15.log"), []byte(sb.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}

// newExportTestServer builds a real admin handler (harden + auth included) on
// a random loopback port, backed by a real audit logger and seeded log files.
func newExportTestServer(t *testing.T, cidr []string) *httptest.Server {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "audit")
	lg, err := audit.New(dir, 7, 100, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lg.Close() })
	seedExportAudit(t, dir)
	cfg := &config.Config{}
	cfg.Admin.User = exportTestUser
	cfg.Admin.Password = exportTestPass
	cfg.Admin.AllowPlain = true
	cfg.Admin.ManagementAllowedCIDR = cidr
	cfg.Sites = []config.Site{{ID: "demo"}, {ID: "shop"}}
	srv := New(&exportTestRuntime{cfg: cfg, lg: lg}, cfg, filepath.Join(t.TempDir(), "config.json"))
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts
}

// exportHTTP sends one request; user=="" (and pass=="") leaves out Basic auth.
func exportHTTP(t *testing.T, ts *httptest.Server, method, path, ct string, body []byte, user, pass string) (int, http.Header, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, ts.URL+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	if user != "" || pass != "" {
		req.SetBasicAuth(user, pass)
	}
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, resp.Header, data
}

func TestAuditExportGETUnchanged(t *testing.T) {
	ts := newExportTestServer(t, nil)
	path := "/api/audit/export?format=csv&since=2026-12-01T00:00:00%2B08:00&until=2026-12-15T00:00:00%2B08:00&site=demo"
	st, h, body := exportHTTP(t, ts, "GET", path, "", nil, exportTestUser, exportTestPass)
	if st != 200 {
		t.Fatalf("GET status = %d, want 200", st)
	}
	if h.Get("Content-Type") != "text/csv; charset=utf-8" {
		t.Errorf("GET Content-Type = %q", h.Get("Content-Type"))
	}
	if !regexp.MustCompile(`^attachment; filename="fbiwaf-audit-\d{8}-\d{6}\.csv"$`).MatchString(h.Get("Content-Disposition")) {
		t.Errorf("GET Content-Disposition = %q", h.Get("Content-Disposition"))
	}
	if got := strings.Count(string(body), "\n"); got != 4 { // header + 3 demo rows
		t.Errorf("GET csv lines = %d, want 4", got)
	}
	// jsonl still uses the old media type, and GET still refuses format=pdf.
	st, h, _ = exportHTTP(t, ts, "GET", "/api/audit/export?format=jsonl", "", nil, exportTestUser, exportTestPass)
	if st != 200 || h.Get("Content-Type") != "application/x-ndjson; charset=utf-8" {
		t.Errorf("GET jsonl: status=%d ct=%q", st, h.Get("Content-Type"))
	}
	st, _, body = exportHTTP(t, ts, "GET", "/api/audit/export?format=pdf", "", nil, exportTestUser, exportTestPass)
	if st != 400 {
		t.Errorf("GET format=pdf status = %d, want 400 (unchanged)", st)
	}
	if !strings.Contains(string(body), "format 只能是 jsonl 或 csv") {
		t.Errorf("GET format=pdf did not explain supported formats: %q", body)
	}
	// Other methods on the path stay 405 with the old Allow header.
	for _, method := range []string{"PUT", "DELETE"} {
		st, h, _ = exportHTTP(t, ts, method, "/api/audit/export", "", nil, exportTestUser, exportTestPass)
		if st != http.StatusMethodNotAllowed {
			t.Errorf("%s status = %d, want 405", method, st)
		}
		if h.Get("Allow") != "GET" {
			t.Errorf("%s Allow = %q, want GET", method, h.Get("Allow"))
		}
	}
}

func TestAuditExportPOSTJobs(t *testing.T) {
	ts := newExportTestServer(t, nil)
	seqRE := regexp.MustCompile(`^exp-\d{8}-(\d{4})$`)
	for i, format := range []string{"jsonl", "csv"} {
		reqBody, _ := json.Marshal(map[string]string{"format": format, "from": exportFrom, "to": exportTo, "site": "demo"})
		st, h, data := exportHTTP(t, ts, "POST", "/api/audit/export", "application/json", reqBody, exportTestUser, exportTestPass)
		if st != 200 {
			t.Fatalf("%s: status = %d body=%q", format, st, data)
		}
		if h.Get("Content-Type") != "application/json; charset=utf-8" {
			t.Errorf("%s: Content-Type = %q", format, h.Get("Content-Type"))
		}
		var job map[string]string
		if err := json.Unmarshal(data, &job); err != nil {
			t.Fatalf("%s: response is not a JSON object: %v; body=%q", format, err, data)
		}
		if len(job) != 2 {
			t.Errorf("%s: response has %d fields, want exactly job_id+url: %v", format, len(job), job)
		}
		if _, ok := job["job_id"]; !ok {
			t.Errorf("%s: missing job_id", format)
		}
		if _, ok := job["url"]; !ok {
			t.Errorf("%s: missing url", format)
		}
		sm := seqRE.FindStringSubmatch(job["job_id"])
		if sm == nil {
			t.Fatalf("%s: job_id %q does not match exp-YYYYMMDD-NNNN", format, job["job_id"])
		}
		if sm[1] != []string{"0001", "0002"}[i] {
			t.Errorf("%s: job_id sequence = %s, want %s", format, sm[1], []string{"0001", "0002"}[i])
		}
		// The URL is literal (no \u0026 HTML escaping) and fully URL-encoded.
		wantURL := "/api/audit/export?format=" + format + "&since=2026-12-01T00%3A00%3A00%2B08%3A00&until=2026-12-15T00%3A00%3A00%2B08%3A00&site=demo"
		if job["url"] != wantURL {
			t.Errorf("%s: url = %q, want %q", format, job["url"], wantURL)
		}
		// GET the url with Basic: same bytes as the legacy GET for the same range.
		gst, gh, gdata := exportHTTP(t, ts, "GET", job["url"], "", nil, exportTestUser, exportTestPass)
		if gst != 200 {
			t.Fatalf("%s: GET job url status = %d", format, gst)
		}
		wantCT := "text/csv; charset=utf-8"
		wantLines := 4 // header + 3 demo rows
		if format == "jsonl" {
			wantCT = "application/x-ndjson; charset=utf-8"
			wantLines = 3
		}
		if gh.Get("Content-Type") != wantCT {
			t.Errorf("%s: job GET Content-Type = %q, want %q", format, gh.Get("Content-Type"), wantCT)
		}
		if got := strings.Count(string(gdata), "\n"); got != wantLines {
			t.Errorf("%s: job GET lines = %d, want %d", format, got, wantLines)
		}
		plain := "/api/audit/export?format=" + format + "&since=2026-12-01T00:00:00%2B08:00&until=2026-12-15T00:00:00%2B08:00&site=demo"
		_, _, pdata := exportHTTP(t, ts, "GET", plain, "", nil, exportTestUser, exportTestPass)
		if !bytes.Equal(gdata, pdata) {
			t.Errorf("%s: job GET body differs from legacy GET", format)
		}
		// GET without Basic is still 401.
		if st, _, _ := exportHTTP(t, ts, "GET", job["url"], "", nil, "", ""); st != 401 {
			t.Errorf("%s: GET job url without auth = %d, want 401", format, st)
		}
	}
	// site omitted: all sites, no site parameter in the url.
	reqBody, _ := json.Marshal(map[string]string{"format": "csv", "from": exportFrom, "to": exportTo})
	st, _, data := exportHTTP(t, ts, "POST", "/api/audit/export", "application/json", reqBody, exportTestUser, exportTestPass)
	if st != 200 {
		t.Fatalf("no-site POST status = %d", st)
	}
	var job map[string]string
	if err := json.Unmarshal(data, &job); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(job["url"], "site=") {
		t.Errorf("no-site url unexpectedly has site: %q", job["url"])
	}
	_, _, gdata := exportHTTP(t, ts, "GET", job["url"], "", nil, exportTestUser, exportTestPass)
	if got := strings.Count(string(gdata), "\n"); got != 5 { // header + 4 in-window rows (3 demo + 1 shop)
		t.Errorf("no-site csv lines = %d, want 5", got)
	}
}

func TestAuditExportPOSTPDF(t *testing.T) {
	ts := newExportTestServer(t, nil)
	for _, lang := range []string{"zh", "en"} {
		reqBody, _ := json.Marshal(map[string]string{"format": "pdf", "from": exportFrom, "to": exportTo, "site": "demo", "lang": lang})
		st, h, data := exportHTTP(t, ts, "POST", "/api/audit/export", "application/json", reqBody, exportTestUser, exportTestPass)
		if st != 200 {
			t.Fatalf("%s: status = %d body=%q", lang, st, data)
		}
		if h.Get("Content-Type") != "application/pdf" {
			t.Errorf("%s: Content-Type = %q", lang, h.Get("Content-Type"))
		}
		if got, want := h.Get("Content-Disposition"), `attachment; filename="fbiwaf-report-2026-12-01-2026-12-15.pdf"`; got != want {
			t.Errorf("%s: Content-Disposition = %q, want %q", lang, got, want)
		}
		if !bytes.HasPrefix(data, []byte("%PDF-")) {
			t.Errorf("%s: body does not start with %%PDF-", lang)
		}
		if n := bytes.Count(data, []byte("/Type /Page /Parent")); n < 1 {
			t.Errorf("%s: page objects = %d, want >= 1", lang, n)
		}
		if h.Get("Content-Length") != "" && h.Get("Content-Length") != itoa(len(data)) {
			t.Errorf("%s: Content-Length = %q, body is %d bytes", lang, h.Get("Content-Length"), len(data))
		}
	}
	// lang omitted defaults to zh: the UTF-16BE hex of the Chinese title.
	reqBody, _ := json.Marshal(map[string]string{"format": "pdf", "from": exportFrom, "to": exportTo})
	st, _, data := exportHTTP(t, ts, "POST", "/api/audit/export", "application/json", reqBody, exportTestUser, exportTestPass)
	if st != 200 {
		t.Fatalf("default-lang pdf status = %d", st)
	}
	if !bytes.Contains(data, []byte(auditPDFUTF16HexForTest("FBI-WAF 防护报告"))) {
		t.Error("default-lang pdf is not the Chinese report")
	}
}

// auditPDFUTF16HexForTest mirrors audit.pdfUTF16Hex for the title check without
// exporting that helper.
func auditPDFUTF16HexForTest(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r > 0xFFFF {
			r -= 0x10000
			b.WriteString(hex4(0xD800 + (r >> 10)))
			b.WriteString(hex4(0xDC00 + (r & 0x3FF)))
			continue
		}
		b.WriteString(hex4(r))
	}
	return b.String()
}

func hex4(r int32) string {
	const digits = "0123456789ABCDEF"
	return string([]byte{digits[(r>>12)&0xF], digits[(r>>8)&0xF], digits[(r>>4)&0xF], digits[r&0xF]})
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

func TestAuditExportPOSTErrors(t *testing.T) {
	ts := newExportTestServer(t, nil)
	const ct = "application/json"
	cases := []struct {
		name string
		body string
		want int
	}{
		{"missing format", `{"from":"` + exportFrom + `","to":"` + exportTo + `"}`, 400},
		{"missing from", `{"format":"csv","to":"` + exportTo + `"}`, 400},
		{"missing to", `{"format":"csv","from":"` + exportFrom + `"}`, 400},
		{"format not in enum", `{"format":"xml","from":"` + exportFrom + `","to":"` + exportTo + `"}`, 400},
		{"from not RFC3339", `{"format":"csv","from":"2026-12-01","to":"` + exportTo + `"}`, 400},
		{"to not RFC3339", `{"format":"csv","from":"` + exportFrom + `","to":"2026-12-15"}`, 400},
		{"lang not in enum on csv", `{"format":"csv","from":"` + exportFrom + `","to":"` + exportTo + `","lang":"fr"}`, 400},
		{"unknown field", `{"format":"csv","from":"` + exportFrom + `","to":"` + exportTo + `","extra":1}`, 400},
		{"malformed JSON", `{"format":"csv"`, 400},
		{"site wrong type", `{"format":"csv","from":"` + exportFrom + `","to":"` + exportTo + `","site":123}`, 400},
		{"to equals from", `{"format":"csv","from":"` + exportFrom + `","to":"` + exportFrom + `"}`, 422},
		{"to before from", `{"format":"csv","from":"` + exportTo + `","to":"` + exportFrom + `"}`, 422},
		{"site does not exist", `{"format":"csv","from":"` + exportFrom + `","to":"` + exportTo + `","site":"nosuch"}`, 422},
		{"pdf site does not exist", `{"format":"pdf","from":"` + exportFrom + `","to":"` + exportTo + `","site":"nosuch"}`, 422},
	}
	for _, tc := range cases {
		st, h, body := exportHTTP(t, ts, "POST", "/api/audit/export", ct, []byte(tc.body), exportTestUser, exportTestPass)
		if st != tc.want {
			t.Errorf("%s: status = %d, want %d; body=%q", tc.name, st, tc.want, body)
		}
		if !strings.HasPrefix(h.Get("Content-Type"), "text/plain") {
			t.Errorf("%s: error Content-Type = %q, want text/plain", tc.name, h.Get("Content-Type"))
		}
	}
	valid := `{"format":"csv","from":"` + exportFrom + `","to":"` + exportTo + `","site":"demo"}`

	// 401: no credentials; existing auth answers with the old Basic challenge.
	st, h, _ := exportHTTP(t, ts, "POST", "/api/audit/export", ct, []byte(valid), "", "")
	if st != 401 {
		t.Errorf("no auth: status = %d, want 401", st)
	}
	if h.Get("WWW-Authenticate") != `Basic realm="FBI-WAF Console", charset="UTF-8"` {
		t.Errorf("no auth: WWW-Authenticate = %q", h.Get("WWW-Authenticate"))
	}
	// 415: body present, Content-Type is not application/json.
	st, _, _ = exportHTTP(t, ts, "POST", "/api/audit/export", "text/plain", []byte(valid), exportTestUser, exportTestPass)
	if st != 415 {
		t.Errorf("text/plain body: status = %d, want 415", st)
	}
	// JSON Content-Type with a charset parameter is still JSON.
	st, _, _ = exportHTTP(t, ts, "POST", "/api/audit/export", "application/json; charset=utf-8", []byte(valid), exportTestUser, exportTestPass)
	if st != 200 {
		t.Errorf("application/json; charset=utf-8: status = %d, want 200", st)
	}

	// 413 boundary: exactly 1 MiB is allowed (trailing spaces are valid JSON
	// whitespace); one byte more is rejected before parsing.
	exact := append([]byte(valid), bytes.Repeat([]byte(" "), MaxBodyBytes-len(valid))...)
	if len(exact) != MaxBodyBytes {
		t.Fatalf("exact body is %d bytes, want %d", len(exact), MaxBodyBytes)
	}
	st, _, body := exportHTTP(t, ts, "POST", "/api/audit/export", ct, exact, exportTestUser, exportTestPass)
	if st != 200 {
		t.Errorf("exactly 1 MiB body: status = %d, want 200; body=%q", st, body)
	}
	over := append([]byte(valid), bytes.Repeat([]byte(" "), MaxBodyBytes+1-len(valid))...)
	if len(over) != MaxBodyBytes+1 {
		t.Fatalf("over body is %d bytes, want %d", len(over), MaxBodyBytes+1)
	}
	st, _, body = exportHTTP(t, ts, "POST", "/api/audit/export", ct, over, exportTestUser, exportTestPass)
	if st != 413 {
		t.Errorf("1 MiB + 1 body: status = %d, want 413; body=%q", st, body)
	}
	if strings.TrimSpace(string(body)) != "请求体超过 1 MiB" {
		t.Errorf("413 body = %q", body)
	}
}

func TestAuditExportPOSTForbiddenByCIDR(t *testing.T) {
	ts := newExportTestServer(t, []string{"10.0.0.0/8"}) // test client is 127.0.0.1
	body := `{"format":"csv","from":"` + exportFrom + `","to":"` + exportTo + `"}`
	st, _, data := exportHTTP(t, ts, "POST", "/api/audit/export", "application/json", []byte(body), exportTestUser, exportTestPass)
	if st != 403 {
		t.Fatalf("status = %d, want 403; body=%q", st, data)
	}
	if strings.TrimSpace(string(data)) != "Forbidden" {
		t.Errorf("403 body = %q", data)
	}
}

func TestAuditExportPOSTRateLimited(t *testing.T) {
	ts := newExportTestServer(t, nil)
	body := `{"format":"csv","from":"` + exportFrom + `","to":"` + exportTo + `"}`
	for i := 0; i < failLimit; i++ {
		st, _, _ := exportHTTP(t, ts, "POST", "/api/audit/export", "application/json", []byte(body), exportTestUser, "wrong-password")
		if st != 401 {
			t.Fatalf("failed attempt %d: status = %d, want 401", i+1, st)
		}
	}
	st, h, data := exportHTTP(t, ts, "POST", "/api/audit/export", "application/json", []byte(body), exportTestUser, exportTestPass)
	if st != 429 {
		t.Fatalf("11th attempt: status = %d, want 429; body=%q", st, data)
	}
	if h.Get("Retry-After") != "60" {
		t.Errorf("Retry-After = %q, want 60", h.Get("Retry-After"))
	}
}
