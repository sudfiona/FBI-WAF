package audit

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// seedReportLog writes events straight into the logger's directory: the PDF
// export reads the same on-disk files as Export, and seeding avoids waiting on
// the background writer goroutine.
func seedReportLog(t *testing.T, dir string, events []Event) {
	t.Helper()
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

func reportTestEvents() []Event {
	cst := time.FixedZone("CST", 8*3600)
	at := func(day, hour int) time.Time {
		return time.Date(2026, 12, day, hour, 0, 0, 0, cst)
	}
	return []Event{
		{Time: at(1, 0), ID: "e1", Site: "demo", ClientIP: "203.0.113.7", Method: "GET", URI: "/login", Status: 403, Action: "deny", RuleID: "942100"},
		{Time: at(2, 8), ID: "e2", Site: "demo", ClientIP: "203.0.113.7", Method: "GET", URI: "/search", Status: 403, Action: "deny", RuleID: "942100"},
		{Time: at(3, 9), ID: "e3", Site: "demo", ClientIP: "192.0.2.55", Method: "GET", URI: "/", Status: 200, Action: "pass"},
		{Time: at(4, 9), ID: "e4", Site: "shop", ClientIP: "198.51.100.20", Method: "GET", URI: "/admin", Status: 403, Action: "deny", RuleID: ScoreOnlyRuleID, ScoreOnly: true},
		// Outside the 12-01..12-15 window, must not be counted.
		{Time: at(20, 9), ID: "e5", Site: "demo", ClientIP: "203.0.113.7", Method: "GET", URI: "/late", Status: 403, Action: "deny", RuleID: "942100"},
	}
}

func pdfPageCount(t *testing.T, body []byte) int {
	t.Helper()
	return bytes.Count(body, []byte("/Type /Page /Parent"))
}

func TestExportPDFReportStructure(t *testing.T) {
	dir := t.TempDir()
	seedReportLog(t, dir, reportTestEvents())
	lg, err := New(dir, 7, 100, false)
	if err != nil {
		t.Fatal(err)
	}
	defer lg.Close()

	cst := time.FixedZone("CST", 8*3600)
	from := time.Date(2026, 12, 1, 0, 0, 0, 0, cst)
	to := time.Date(2026, 12, 15, 0, 0, 0, 0, cst)

	var zh bytes.Buffer
	n, err := lg.Export(&zh, "pdf", Filter{Site: "demo", Since: from, Until: to, Lang: "zh"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if n != 3 { // e1, e2, e3: e4 is another site, e5 is out of range
		t.Fatalf("Export pdf rows = %d, want 3", n)
	}
	body := zh.Bytes()
	if !bytes.HasPrefix(body, []byte("%PDF-1.4")) {
		t.Fatalf("pdf does not start with %%PDF-1.4: %q", body[:8])
	}
	if got := pdfPageCount(t, body); got != 1 {
		t.Fatalf("page count = %d, want 1", got)
	}
	for _, want := range []string{"/Type /Pages", "/Count 1", "/STSong-Light", "/UniGB-UCS2-H", "/ToUnicode", "/F1 3 0 R", "/F2 5 0 R"} {
		if !bytes.Contains(body, []byte(want)) {
			t.Errorf("pdf missing %q", want)
		}
	}
	// The title is written as UTF-16BE hex through the Type0 font.
	if !strings.Contains(string(body), pdfUTF16Hex("FBI-WAF 防护报告")) {
		t.Error("zh pdf does not contain the UTF-16BE encoded Chinese title")
	}
	// xref offset must point at a real xref table.
	m := regexp.MustCompile(`startxref\n(\d+)\n%%EOF\n$`).FindSubmatch(body)
	if m == nil {
		t.Fatal("pdf has no startxref or end-of-file trailer")
	}
	off, _ := strconv.Atoi(string(m[1]))
	if off <= 0 || off >= len(body) || !bytes.HasPrefix(body[off:], []byte("xref\n0 ")) {
		t.Fatalf("startxref offset %d does not point at an xref table", off)
	}

	// English report: same structure, ASCII title in a Helvetica font.
	var en bytes.Buffer
	if _, err := lg.Export(&en, "pdf", Filter{Site: "demo", Since: from, Until: to, Lang: "en"}, 0); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(en.Bytes(), []byte("FBI-WAF Protection Report")) {
		t.Error("en pdf does not contain the English title")
	}
	if bytes.Contains(en.Bytes(), []byte(pdfUTF16Hex("FBI-WAF 防护报告"))) {
		t.Error("en pdf unexpectedly contains the Chinese title")
	}

	// Empty result is still a valid one-page report.
	var empty bytes.Buffer
	if n, err := lg.Export(&empty, "pdf", Filter{Site: "nosuch", Since: from, Until: to, Lang: "zh"}, 0); err != nil || n != 0 {
		t.Fatalf("empty pdf Export = (%d, %v), want (0, nil)", n, err)
	}
	if !bytes.HasPrefix(empty.Bytes(), []byte("%PDF-1.4")) || pdfPageCount(t, empty.Bytes()) != 1 {
		t.Error("empty-result pdf is not a valid one-page document")
	}
}

func TestExportPDFPaginates(t *testing.T) {
	dir := t.TempDir()
	cst := time.FixedZone("CST", 8*3600)
	events := make([]Event, 0, 400)
	for i := 0; i < 400; i++ {
		events = append(events, Event{
			Time: time.Date(2026, 12, 2, 0, i%24, i%60, 0, cst), ID: "p" + strconv.Itoa(i),
			Site: "demo", ClientIP: "203.0.113.7", Method: "GET", URI: "/path/" + strconv.Itoa(i),
			Status: 403, Action: "deny", RuleID: "942100",
		})
	}
	seedReportLog(t, dir, events)
	lg, err := New(dir, 7, 100, false)
	if err != nil {
		t.Fatal(err)
	}
	defer lg.Close()
	var buf bytes.Buffer
	from := time.Date(2026, 12, 1, 0, 0, 0, 0, cst)
	to := time.Date(2026, 12, 15, 0, 0, 0, 0, cst)
	n, err := lg.Export(&buf, "pdf", Filter{Site: "demo", Since: from, Until: to, Lang: "en"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if n != 400 {
		t.Fatalf("rows = %d, want 400", n)
	}
	pages := pdfPageCount(t, buf.Bytes())
	if pages < 2 {
		t.Fatalf("page count = %d, want >= 2 for a capped 200-row report", pages)
	}
	if !bytes.Contains(buf.Bytes(), []byte("/Count "+strconv.Itoa(pages)+" ")) {
		t.Errorf("Pages /Count does not match %d page objects", pages)
	}
	if !bytes.Contains(buf.Bytes(), []byte("Showing the first 200 of 400 events.")) {
		t.Error("truncation note for the 200-row detail cap is missing")
	}
}
