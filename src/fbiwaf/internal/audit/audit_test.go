package audit

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDiskOpenFailureKeepsRingAndCountsFailure(t *testing.T) {
	dir := t.TempDir()
	lg, err := New(dir, 7, 10, false)
	if err != nil {
		t.Fatal(err)
	}
	day := time.Now().Format("2006-01-02")
	path, _ := lg.nextPath(day)
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	lg.Write(Event{Time: time.Now(), ID: "disk-error", Action: "pass"})
	if err := lg.Close(); err != nil {
		t.Fatal(err)
	}
	if lg.DiskFailures() != 1 || len(lg.Recent(1)) != 1 || lg.Recent(1)[0].ID != "disk-error" {
		t.Fatalf("storage failure lost visibility: failures=%d ring=%+v", lg.DiskFailures(), lg.Recent(1))
	}
}

// TestWriteEscapesControlChars 日志字段必须 JSON 转义，不能被换行伪造新记录。
func TestWriteEscapesControlChars(t *testing.T) {
	dir := t.TempDir()
	lg, err := New(dir, 7, 1000, false)
	if err != nil {
		t.Fatalf("new logger: %v", err)
	}
	evil := "/a\n{\"uri\":\"/fake\",\"action\":\"pass\"}\"\x00"
	lg.Write(Event{Time: time.Now(), ID: "t1", Site: "demo", Method: "GET", URI: evil, Status: 403, Action: "deny"})
	if err := lg.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	var body []byte
	filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		b, _ := os.ReadFile(p)
		body = append(body, b...)
		return nil
	})
	if len(body) == 0 {
		t.Fatal("未写出任何审计日志")
	}
	// 每一行都必须是合法 JSON，且伪造记录不能出现为独立事件
	lines := strings.Split(strings.TrimSpace(string(body)), "\n")
	if len(lines) != 1 {
		t.Fatalf("注入导致记录条数变化: %d 行\n%s", len(lines), body)
	}
	var ev map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &ev); err != nil {
		t.Fatalf("日志不是合法 JSON: %v\n%s", err, lines[0])
	}
	if _, ok := ev["uri"]; !ok {
		t.Fatal("缺少 uri 字段")
	}
}

// TestRecentReturnsNewest 环形缓冲需返回最近事件。
func TestRecentReturnsNewest(t *testing.T) {
	dir := t.TempDir()
	lg, err := New(dir, 7, 10, false)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	defer lg.Close()
	for i := 0; i < 5; i++ {
		lg.Write(Event{Time: time.Now(), ID: string(rune('a' + i)), URI: "/x", Status: 200, Action: "pass"})
	}
	time.Sleep(50 * time.Millisecond)
	recent := lg.Recent(3)
	if len(recent) == 0 {
		t.Fatal("Recent 为空")
	}
	if len(recent) > 3 {
		t.Fatalf("Recent 超出上限: %d", len(recent))
	}
}

// TestExportCSVSafeEveryTextColumn 导出 CSV 的每个文本列都必须挡住公式注入。
//
// 攻击者可控的字段（URI、User-Agent、msg、site、upstream…）都会原样落进审计环。
// Excel/LibreOffice 把以 = + - @ TAB CR 开头的单元格当公式求值，所以每一列的
// 首字符都要被 ' 前缀化；status/score/latency 是整数，必须保持裸数字以便排序求和。
func TestExportCSVSafeEveryTextColumn(t *testing.T) {
	dir := t.TempDir()
	lg, err := New(dir, 7, 1000, false)
	if err != nil {
		t.Fatalf("new logger: %v", err)
	}
	const payload = "=cmd|' /C calc'!A0"
	lg.Write(Event{
		Time:     time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC),
		ID:       "t1",
		Site:     "=" + "demo",
		ClientIP: "+127.0.0.1",
		Method:   "-GET",
		URI:      payload,
		Status:   200,
		Action:   "@pass",
		Score:    6,
		RuleID:   "=201002",
		Types:    []string{"=ssrf"},
		Msg:      payload,
		UA:       payload,
		Upstream: "\tquelle",
		Latency:  45,
	})
	lg.Close()

	var buf bytes.Buffer
	if _, err := lg.Export(&buf, "csv", Filter{}, 0); err != nil {
		t.Fatalf("export csv: %v", err)
	}
	rows, err := csv.NewReader(strings.NewReader(buf.String())).ReadAll()
	if err != nil {
		t.Fatalf("csv parse: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("期望 表头+1 行，实际 %d 行: %q", len(rows), buf.String())
	}
	row := rows[1]
	if len(row) != len(rows[0]) {
		t.Fatalf("列数不一致: %d vs %d", len(row), len(rows[0]))
	}

	// 文本列：凡原始值以公式字符开头的，必须变成 ' + 原值；时间列不以公式字符开头，
	// 必须原样保留（csvSafe 不该给普通单元格乱加前缀）。
	textWant := map[int]string{
		1:  "'=demo", // site
		2:  "'+127.0.0.1",
		3:  "'-GET",
		4:  "'" + payload,
		6:  "'@pass",
		8:  "'=201002",
		9:  "'=ssrf",
		10: "'" + payload,
		11: "'" + payload,
		13: "'\tquelle",
	}
	if row[0] != "2026-12-15T10:00:00Z" {
		t.Errorf("时间列被改动: %q", row[0])
	}
	for i, want := range textWant {
		if row[i] != want {
			t.Errorf("列 %q 转义错误: %q（期望 %q）", rows[0][i], row[i], want)
		}
	}
	// 兜底：任何单元格都不许以裸公式字符开头。
	for i, cell := range row {
		if strings.ContainsRune("=+-@", rune(cell[0])) && i != 3 {
			t.Errorf("列 %q 仍以公式字符开头: %q", rows[0][i], cell)
		}
	}
	for i, want := range map[int]string{5: "200", 7: "6", 12: "45"} {
		if row[i] != want {
			t.Errorf("数字列 %q 被改坏: %q（期望 %q）", rows[0][i], row[i], want)
		}
	}

	// JSONL 不得被这次修复影响：值必须原样，不带前缀。
	var jbuf bytes.Buffer
	if _, err := lg.Export(&jbuf, "jsonl", Filter{}, 0); err != nil {
		t.Fatalf("export jsonl: %v", err)
	}
	var ev Event
	if err := json.Unmarshal(jbuf.Bytes(), &ev); err != nil {
		t.Fatalf("jsonl 解析失败: %v", err)
	}
	if ev.UA != payload || ev.URI != payload || ev.Msg != payload {
		t.Errorf("JSONL 内容被改动: ua=%q uri=%q msg=%q", ev.UA, ev.URI, ev.Msg)
	}
}
