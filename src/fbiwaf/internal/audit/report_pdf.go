package audit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

// 本文件实现 §12.1 的 PDF 防护报告：Export 收到 format="pdf" 时走这里。
// 报告不落盘、不依赖外部库，直接按 A4 版式生成一份最小的 PDF 1.4 文档：
//   - 中文用 Type0 字体 STSong-Light + UniGB-UCS2-H（不嵌入字体，阅读器按
//     Adobe-GB1 字符集替换），并带 ToUnicode CMap，保证文本可提取；
//   - 英文用内置 Helvetica / Helvetica-Bold；非 Latin-1 的字符降级为 '?'；
//   - 内容只来自与 GET 导出相同的磁盘审计记录，过滤口径沿用 Filter.match。
const (
	pdfWidth     = 595.0 // A4, pt
	pdfHeight    = 842.0
	pdfMarginX   = 40.0
	pdfTopY      = 792.0
	pdfBottomY   = 62.0
	pdfFooterY   = 28.0
	pdfDetailCap = 200
)

// nameCount 是“高频规则 / 高频来源 IP”榜的一项。
type nameCount struct {
	name  string
	count int
}

// reportStats 是 PDF 报告的汇总视图，由 exportPDF 一次扫描得到。
type reportStats struct {
	total, blocked, passed int
	distinctRules          int
	distinctIPs            int
	topRules               []nameCount
	topIPs                 []nameCount
	detail                 []Event
}

// pdfLine 是排版前的一行；空文本行表示分隔空行。
type pdfLine struct {
	text string
	size float64
	bold bool
}

// exportPDF 扫描 f 命中的审计记录（与 Export 相同的文件顺序与上限），
// 生成 PDF 写入 w，返回命中的记录数。
func (l *Logger) exportPDF(w io.Writer, f Filter, limit int) (int, error) {
	lang := f.Lang
	if lang != "en" {
		lang = "zh"
	}
	var st reportStats
	byRule := map[string]int{}
	byIP := map[string]int{}
	n, err := l.walkExport(f, limit, func(ev Event) {
		st.total++
		if ev.Action == "deny" || ev.Action == "drop" || ev.RawBlock {
			st.blocked++
		} else {
			st.passed++
		}
		if ev.RuleID != "" {
			byRule[ev.RuleID]++
		}
		if ev.ClientIP != "" {
			byIP[ev.ClientIP]++
		}
		if len(st.detail) < pdfDetailCap {
			st.detail = append(st.detail, ev)
		}
	})
	if err != nil {
		return n, err
	}
	st.distinctRules = len(byRule)
	st.distinctIPs = len(byIP)
	st.topRules = topCounts(byRule, 5)
	st.topIPs = topCounts(byIP, 5)
	doc := buildReportPDF(lang, f, st)
	if _, err := w.Write(doc); err != nil {
		return n, err
	}
	return n, nil
}

// walkExport 按与 Export 相同的顺序遍历命中的记录：文件按名字升序、行按写入
// 顺序，最多 limit 条。它只用于 PDF（jsonl/csv 的既有循环保持原样）。
func (l *Logger) walkExport(f Filter, limit int, fn func(Event)) (int, error) {
	if limit <= 0 || limit > 1000000 {
		limit = 1000000
	}
	files := l.Files()
	sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })
	written := 0
	for _, fi := range files {
		if written >= limit {
			break
		}
		path := filepath.Join(l.dir, fi.Name)
		rd, closeFn, err := openMaybeGzip(path)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(rd)
		sc.Buffer(make([]byte, 0, 64*1024), 4<<20)
		for sc.Scan() {
			var ev Event
			if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
				continue
			}
			if !f.match(ev) {
				continue
			}
			fn(ev)
			written++
			if written >= limit {
				break
			}
		}
		closeFn()
	}
	return written, nil
}

// topCounts 返回按次数降序、同次数按名字升序的前 n 项。
func topCounts(m map[string]int, n int) []nameCount {
	out := make([]nameCount, 0, len(m))
	for k, v := range m {
		out = append(out, nameCount{k, v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].count != out[j].count {
			return out[i].count > out[j].count
		}
		return out[i].name < out[j].name
	})
	if n > 0 && len(out) > n {
		out = out[:n]
	}
	return out
}

// buildReportPDF 把统计结果排成若干页并序列化为完整的 PDF 字节串。
func buildReportPDF(lang string, f Filter, st reportStats) []byte {
	zh := lang != "en"
	pick := func(z, e string) string {
		if zh {
			return z
		}
		return e
	}
	lines := make([]pdfLine, 0, 128)
	add := func(size float64, bold bool, text string) {
		lines = append(lines, pdfLine{text: text, size: size, bold: bold})
	}
	blank := func() { lines = append(lines, pdfLine{text: "", size: 6}) }

	add(20, true, pick("FBI-WAF 防护报告", "FBI-WAF Protection Report"))
	blank()
	add(10, false, pick("时间范围：", "Time range: ")+f.Since.Format(time.RFC3339)+" ~ "+f.Until.Format(time.RFC3339))
	siteText := f.Site
	if siteText == "" {
		siteText = pick("全部站点", "All sites")
	}
	add(10, false, pick("站点：", "Site: ")+siteText)
	add(10, false, pick("生成时间：", "Generated: ")+time.Now().Format(time.RFC3339))
	blank()
	add(13, true, pick("一、总览", "1. Summary"))
	add(10, false, pick("事件总数：", "Total events: ")+strconv.Itoa(st.total))
	add(10, false, pick("拦截：", "Blocked: ")+strconv.Itoa(st.blocked)+pick("    放行：", "    Passed: ")+strconv.Itoa(st.passed))
	add(10, false, pick("命中规则数（去重）：", "Distinct rules: ")+strconv.Itoa(st.distinctRules)+pick("    来源 IP 数（去重）：", "    Distinct source IPs: ")+strconv.Itoa(st.distinctIPs))
	blank()
	add(13, true, pick("二、高频规则（前 5）", "2. Top 5 rules"))
	if len(st.topRules) == 0 {
		add(10, false, pick("（无）", "(none)"))
	}
	for i, nc := range st.topRules {
		add(10, false, fmt.Sprintf("%d. %s - %d", i+1, nc.name, nc.count))
	}
	blank()
	add(13, true, pick("三、高频来源 IP（前 5）", "3. Top 5 source IPs"))
	if len(st.topIPs) == 0 {
		add(10, false, pick("（无）", "(none)"))
	}
	for i, nc := range st.topIPs {
		add(10, false, fmt.Sprintf("%d. %s - %d", i+1, nc.name, nc.count))
	}
	blank()
	add(13, true, fmt.Sprintf(pick("四、事件明细（前 %d 条）", "4. Event details (first %d)"), pdfDetailCap))
	if st.total > len(st.detail) {
		add(9, false, fmt.Sprintf(pick("仅列出前 %d 条，共 %d 条。", "Showing the first %d of %d events."), len(st.detail), st.total))
	}
	if len(st.detail) == 0 {
		add(10, false, pick("区间内没有匹配的审计事件。", "No matching audit events in this range."))
	} else {
		add(9, true, pick("时间 | 来源 IP | 方法 | URI | 状态 | 动作 | 规则", "Time | Client IP | Method | URI | Status | Action | Rule"))
		for _, ev := range st.detail {
			rule := ev.RuleID
			if rule == "" {
				rule = "-"
			}
			add(8.5, false, ev.Time.Format("2006-01-02 15:04:05")+" | "+ev.ClientIP+" | "+ev.Method+" | "+ev.URI+" | "+strconv.Itoa(ev.Status)+" | "+ev.Action+" | "+rule)
		}
	}

	// ---- 分页：每页一个内容流，页脚居中写“第 i 页 / 共 n 页”。----
	type pdfPage struct{ content bytes.Buffer }
	pages := []*pdfPage{{}}
	cur := pages[0]
	y := pdfTopY
	wrapWidth := pdfWidth - 2*pdfMarginX
	newPage := func() {
		cur = &pdfPage{}
		pages = append(pages, cur)
		y = pdfTopY
	}
	for _, ln := range lines {
		size := ln.size
		if ln.text == "" {
			if y-size < pdfBottomY {
				newPage()
			}
			y -= size
			continue
		}
		font := "F1"
		if zh {
			font = "F2"
		} else if ln.bold {
			font = "F3"
		}
		for _, wt := range wrapPDFText(ln.text, size, zh, wrapWidth) {
			if y-size*1.35 < pdfBottomY {
				newPage()
			}
			baseline := y - size
			pdfDrawText(&cur.content, font, size, pdfMarginX, baseline, wt)
			y -= size * 1.45
		}
	}
	totalPages := len(pages)
	for i, pg := range pages {
		var footer string
		if zh {
			footer = fmt.Sprintf("第 %d 页 / 共 %d 页", i+1, totalPages)
			w := float64(len([]rune(footer))) * 8
			pdfDrawText(&pg.content, "F2", 8, pdfWidth-pdfMarginX-w, pdfFooterY, footer)
		} else {
			footer = fmt.Sprintf("Page %d of %d", i+1, totalPages)
			w := float64(len(footer)) * 4.4
			pdfDrawText(&pg.content, "F1", 8, pdfWidth-pdfMarginX-w, pdfFooterY, footer)
		}
	}

	// ---- 对象表：1 Catalog / 2 Pages / 3 Helvetica / 4 Helvetica-Bold /
	// 5 Type0 中文字体 / 6 CIDFont / 7 ToUnicode / 8 FontDescriptor，
	// 之后每页两个对象（Page 在前，Contents 紧随）。
	const firstPageObj = 9
	var buf bytes.Buffer
	offsets := make([]int, 0, 8+2*totalPages)
	writeObj := func(id int, body string) {
		offsets = append(offsets, buf.Len())
		fmt.Fprintf(&buf, "%d 0 obj\n%s\nendobj\n", id, body)
	}
	buf.WriteString("%PDF-1.4\n")
	buf.Write([]byte{'%', 0xE2, 0xE3, 0xCF, 0xD3, '\n'})
	writeObj(1, "<< /Type /Catalog /Pages 2 0 R >>")
	kids := make([]string, 0, totalPages)
	for i := range pages {
		kids = append(kids, fmt.Sprintf("%d 0 R", firstPageObj+2*i))
	}
	writeObj(2, fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.Join(kids, " "), totalPages))
	writeObj(3, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
	writeObj(4, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
	writeObj(5, "<< /Type /Font /Subtype /Type0 /BaseFont /STSong-Light /Encoding /UniGB-UCS2-H /DescendantFonts [6 0 R] /ToUnicode 7 0 R >>")
	writeObj(6, "<< /Type /Font /Subtype /CIDFontType0 /BaseFont /STSong-Light /CIDSystemInfo << /Registry (Adobe) /Ordering (GB1) /Supplement 4 >> /FontDescriptor 8 0 R /DW 1000 >>")
	writeObj(7, fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(pdfToUnicodeCMap), pdfToUnicodeCMap))
	writeObj(8, "<< /Type /FontDescriptor /FontName /STSong-Light /Flags 4 /FontBBox [-25 -254 1000 880] /ItalicAngle 0 /Ascent 880 /Descent -120 /CapHeight 880 /StemV 80 >>")
	for i, pg := range pages {
		pageID := firstPageObj + 2*i
		contentID := pageID + 1
		writeObj(pageID, fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R /F2 5 0 R /F3 4 0 R >> >> /Contents %d 0 R >>", contentID))
		writeObj(contentID, fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", pg.content.Len(), pg.content.String()))
	}
	xrefPos := buf.Len()
	fmt.Fprintf(&buf, "xref\n0 %d\n", len(offsets)+1)
	buf.WriteString("0000000000 65535 f \n")
	for _, off := range offsets {
		fmt.Fprintf(&buf, "%010d 00000 n \n", off)
	}
	fmt.Fprintf(&buf, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(offsets)+1, xrefPos)
	return buf.Bytes()
}

// pdfToUnicodeCMap 把 Type0 字符串里的 UCS-2 码位原样映射回 Unicode，
// 让 PDF 解析器能直接提取出中文正文（而不是 CID 数字）。
const pdfToUnicodeCMap = `/CIDInit /ProcSet findresource begin
12 dict begin
begincmap
/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def
/CMapName /Adobe-Identity-UCS def
/CMapType 2 def
1 begincodespacerange
<0000> <FFFF>
endcodespacerange
1 beginbfrange
<0000> <FFFF> <0000>
endbfrange
endcmap
CMapName currentdict /CMap defineresource pop
end
end`

// pdfDrawText 写一条文本绘制指令（BT…ET）。font 为 F2 时用 UTF-16BE 十六进制
// 串（配 UniGB-UCS2-H）；Helvetica 用转义后的字面串，非 Latin-1 字符写 '?'。
func pdfDrawText(b *bytes.Buffer, font string, size, x, baseline float64, text string) {
	fmt.Fprintf(b, "BT /%s %.2f Tf 1 0 0 1 %.2f %.2f Tm ", font, size, x, baseline)
	if font == "F2" {
		fmt.Fprintf(b, "<%s> Tj ET\n", pdfUTF16Hex(text))
		return
	}
	fmt.Fprintf(b, "(%s) Tj ET\n", pdfEscapeASCII(text))
}

// pdfUTF16Hex 把文本编码为 UTF-16BE 的大写十六进制串。
func pdfUTF16Hex(s string) string {
	u := utf16.Encode([]rune(s))
	var b strings.Builder
	b.Grow(len(u) * 4)
	for _, c := range u {
		fmt.Fprintf(&b, "%04X", c)
	}
	return b.String()
}

// pdfEscapeASCII 转义 PDF 字面串中的 \ ( )；控制字符和非 Latin-1 字符写成 '?'，
// 避免在 Helvetica 的 WinAnsiEncoding 下产生乱码。
func pdfEscapeASCII(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\\' || r == '(' || r == ')':
			b.WriteByte('\\')
			b.WriteByte(byte(r))
		case r >= 0x20 && r < 0x7F:
			b.WriteByte(byte(r))
		case r >= 0xA0 && r <= 0xFF:
			b.WriteByte(byte(r))
		default:
			b.WriteByte('?')
		}
	}
	return b.String()
}

// pdfRuneWidth 是排版折行用的粗估宽度（pt）：中文字体里 ASCII 半宽、汉字全宽；
// Helvetica 用 0.55em 的保守均值。只影响折行位置，不写入 PDF 度量。
func pdfRuneWidth(r rune, size float64, zh bool) float64 {
	if zh {
		if r < 0x2E80 {
			return 0.5 * size
		}
		return 1.0 * size
	}
	return 0.55 * size
}

func pdfTextWidth(s string, size float64, zh bool) float64 {
	w := 0.0
	for _, r := range s {
		w += pdfRuneWidth(r, size, zh)
	}
	return w
}

// wrapPDFText 按最大宽度把一行折成多行。中文按字折行；英文优先按空格折行，
// 单个超长 token（例如很长的 URI）再按字符硬切。
func wrapPDFText(s string, size float64, zh bool, maxW float64) []string {
	if s == "" {
		return []string{""}
	}
	if zh {
		return wrapPDFRunes(s, size, true, maxW)
	}
	var out []string
	cur := ""
	curW := 0.0
	spaceW := pdfRuneWidth(' ', size, false)
	for _, wd := range strings.Split(s, " ") {
		ww := pdfTextWidth(wd, size, false)
		if cur != "" && curW+spaceW+ww > maxW {
			out = append(out, cur)
			cur, curW = "", 0
		}
		if ww > maxW {
			if cur != "" {
				out = append(out, cur)
				cur, curW = "", 0
			}
			parts := wrapPDFRunes(wd, size, false, maxW)
			out = append(out, parts[:len(parts)-1]...)
			cur = parts[len(parts)-1]
			curW = pdfTextWidth(cur, size, false)
			continue
		}
		if cur == "" {
			cur, curW = wd, ww
		} else {
			cur += " " + wd
			curW += spaceW + ww
		}
	}
	if cur != "" || len(out) == 0 {
		out = append(out, cur)
	}
	return out
}

func wrapPDFRunes(s string, size float64, zh bool, maxW float64) []string {
	var out []string
	var cur strings.Builder
	w := 0.0
	for _, r := range s {
		rw := pdfRuneWidth(r, size, zh)
		if w+rw > maxW && cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
			w = 0
		}
		cur.WriteRune(r)
		w += rw
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	if len(out) == 0 {
		out = []string{""}
	}
	return out
}
