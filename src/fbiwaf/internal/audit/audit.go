package audit

import (
	"bufio"
	"compress/gzip"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Event is one auditable request/response record.
// ScoreOnlyRuleID is the attribution value written to rule_id when a block
// came from the accumulated anomaly score instead of one matching rule. It is a
// sentinel, not a rule number: no entry in the rule library answers to it, so an
// operator reading the audit trail knows to look at the score, not the ruleset.
const ScoreOnlyRuleID = "score-only"

// KindRequest explicitly identifies a business HTTP request observation. Empty
// kinds (including legacy records), system and management events are not traffic.
const KindRequest = "request"

type Event struct {
	Kind     string    `json:"kind,omitempty"`
	Time     time.Time `json:"time"`
	ID       string    `json:"id"`
	Site     string    `json:"site"`
	ClientIP string    `json:"client_ip"`
	Country  string    `json:"country,omitempty"`
	Method   string    `json:"method"`
	URI      string    `json:"uri"`
	Host     string    `json:"host"`
	Status   int       `json:"status"`
	Action   string    `json:"action"`
	Score    int       `json:"score"`
	RuleID   string    `json:"rule_id,omitempty"`
	// ScoreOnly marks a block that came only from the accumulated anomaly score.
	// When ScoreOnly is true, RuleID is fixed to ScoreOnlyRuleID ("score-only")
	// and is NOT a real rule number.
	ScoreOnly bool     `json:"score_only,omitempty"`
	Msg       string   `json:"msg,omitempty"`
	Types     []string `json:"types,omitempty"`
	UA        string   `json:"ua,omitempty"`
	Upstream  string   `json:"upstream,omitempty"`
	Latency   int64    `json:"latency_ms"`
	// LatencyAvailable distinguishes a measured sub-millisecond zero from a
	// default zero on events that never measured request latency.
	LatencyAvailable bool    `json:"latency_available,omitempty"`
	Findings         int     `json:"findings"`
	ReqBody          string  `json:"req_body,omitempty"`
	ResBody          string  `json:"res_body,omitempty"`
	RawBlock         bool    `json:"raw_block,omitempty"`
	FinalVerdict     string  `json:"final_verdict,omitempty"`
	PolicyVersion    string  `json:"policy_version,omitempty"`
	DecisionProfile  string  `json:"decision_profile,omitempty"`
	DecisionScore    float64 `json:"decision_score,omitempty"`
	EvidenceStatus   string  `json:"evidence_status,omitempty"`
}

func (e Event) IsRequest() bool { return e.Kind == KindRequest }

// Logger keeps a ring buffer for the console and hands disk writes to a
// background goroutine: request latency must not depend on fsync.
type Logger struct {
	mu          sync.Mutex
	dir         string
	retain      int
	maxKeep     int
	ring        []Event
	head        int
	size        int
	ringEvicted int64
	storeBody   bool

	// rotation
	maxBytes int64
	compress bool
	written  int64

	// 落盘限速与目录上限（由配置注入）
	ratePerSec int
	rateSkip   atomic.Int64
	dirCapMB   int

	ch           chan Event
	closed       bool
	wg           sync.WaitGroup
	dropped      atomic.Int64
	diskFailures atomic.Int64

	blocked atomic.Int64
	passed  atomic.Int64
	total   atomic.Int64
}

// queueDepth bounds how many events may wait for the writer.
const queueDepth = 16384

// DefaultMaxMB is the per-file size ceiling used when the operator leaves
// audit.max_mb unset. A single day of traffic at 1 kQPS is about 1.3 GB, which
// is exactly the incident this cap exists to prevent.
const DefaultMaxMB = 256

// New builds a logger rooted at dir.
func New(dir string, retainDays, maxEvents int, storeBody bool) (*Logger, error) {
	if dir == "" {
		dir = "data/audit"
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	if maxEvents <= 0 {
		maxEvents = 5000
	}
	l := &Logger{
		dir:       dir,
		retain:    retainDays,
		maxKeep:   maxEvents,
		ring:      make([]Event, maxEvents),
		storeBody: storeBody,
		maxBytes:  int64(DefaultMaxMB) << 20,
		ch:        make(chan Event, queueDepth),
	}
	l.wg.Add(1)
	go l.loop()
	return l, nil
}

// SetRotation configures size based rotation. maxMB <= 0 keeps the default cap;
// the previous day-only behaviour is gone on purpose, it filled a disk in one
// load test.
func (l *Logger) SetRotation(maxMB int, compress bool) {
	if maxMB <= 0 {
		maxMB = DefaultMaxMB
	}
	l.mu.Lock()
	l.maxBytes = int64(maxMB) << 20
	l.compress = compress
	l.mu.Unlock()
}

// SetRateLimit 限制每秒落盘的审计条数。只有 writer goroutine 读它。
func (l *Logger) SetRateLimit(perSec int) {
	l.mu.Lock()
	l.ratePerSec = perSec
	l.mu.Unlock()
}

// RateSkipped 返回因限速降采样而未落盘的条数。唯一调用方是
// internal/admin 的 /api/audit/stats（audit.rate_skipped），用于审计自检。
// 本项目没有 /metrics 端点，别再把这个数字写成监控指标。
func (l *Logger) RateSkipped() int64 { return l.rateSkip.Load() }

// SetDirCapMB 给整个审计目录设硬上限，超出后删最旧文件（当前写文件不删）。
func (l *Logger) SetDirCapMB(mb int) {
	l.mu.Lock()
	l.dirCapMB = mb
	l.mu.Unlock()
}

// Write records an event without blocking on disk I/O.
func (l *Logger) Write(ev Event) {
	l.total.Add(1)
	if ev.Action == "deny" || ev.Action == "drop" || ev.RawBlock {
		l.blocked.Add(1)
	} else {
		l.passed.Add(1)
	}
	if !l.storeBody {
		ev.ReqBody = ""
		ev.ResBody = ""
	} else {
		ev.ReqBody = clip(ev.ReqBody, 2048)
		ev.ResBody = clip(ev.ResBody, 2048)
	}

	l.mu.Lock()
	l.ring[l.head] = ev
	l.head = (l.head + 1) % l.maxKeep
	if l.size < l.maxKeep {
		l.size++
	} else {
		l.ringEvicted++
	}
	closed := l.closed
	l.mu.Unlock()

	if closed {
		return
	}
	select {
	case l.ch <- ev:
	default:
		// 队列满时丢弃审计而不是拖慢业务请求
		l.dropped.Add(1)
	}
}

// loop owns the log file; only this goroutine touches disk.
func (l *Logger) loop() {
	defer l.wg.Done()
	var (
		file *os.File
		day  string
		// token bucket，仅本 goroutine 访问
		tokens  float64
		refill  time.Time
		skipped int64
	)
	// throttled 返回 true 表示这条事件不落盘。超过速率后只对非拦截事件
	// 做 1/20 降采样，deny/drop/blocked-response 一律保留证据。
	throttled := func(ev Event) bool {
		l.mu.Lock()
		per := l.ratePerSec
		l.mu.Unlock()
		if per <= 0 {
			return false
		}
		now := time.Now()
		if refill.IsZero() {
			refill = now
			tokens = float64(per)
		}
		tokens += now.Sub(refill).Seconds() * float64(per)
		if tokens > float64(per) {
			tokens = float64(per)
		}
		refill = now
		if tokens >= 1 {
			tokens--
			return false
		}
		if ev.Action == "deny" || ev.Action == "drop" || ev.RawBlock {
			return false
		}
		skipped++
		l.rateSkip.Add(1)
		return skipped%20 != 0
	}
	open := func(d string) bool {
		path, size := l.nextPath(d)
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
		if err != nil {
			l.diskFailures.Add(1)
			return false
		}
		file, day, l.written = f, d, size
		l.cleanup(d)
		return true
	}
	rotate := func() {
		if file == nil {
			return
		}
		old := file.Name()
		_ = file.Close()
		file = nil
		if l.compressNow() {
			go compressFile(old)
		}
	}
	appendEvent := func(ev Event) {
		if throttled(ev) {
			return
		}
		d := ev.Time.Format("2006-01-02")
		if file == nil || day != d {
			if file != nil {
				_ = file.Close()
				file = nil
			}
			if !open(d) {
				return
			}
		}
		b, err := json.Marshal(ev)
		if err != nil {
			l.diskFailures.Add(1)
			return
		}
		b = append(b, '\n')
		n, err := file.Write(b)
		if err != nil {
			l.diskFailures.Add(1)
			return
		}
		l.written += int64(n)
		if l.limitBytes() > 0 && l.written >= l.limitBytes() {
			rotate()
		}
	}
	for ev := range l.ch {
		appendEvent(ev)
	}
	if file != nil {
		_ = file.Close()
	}
}

func (l *Logger) limitBytes() int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.maxBytes
}

func (l *Logger) compressNow() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.compress
}

// nextPath picks the next writable file for a day and returns its size when it
// already exists, so rotation counters survive a restart.
func (l *Logger) nextPath(day string) (string, int64) {
	for seq := 0; seq < 10000; seq++ {
		name := "audit-" + day
		if seq > 0 {
			name += "." + strconv.Itoa(seq)
		}
		path := filepath.Join(l.dir, name+".log")
		st, err := os.Stat(path)
		if err == nil {
			if st.Size() < l.limitBytes() {
				return path, st.Size()
			}
			continue
		}
		return path, 0
	}
	return filepath.Join(l.dir, "audit-"+day+".log"), 0
}

func compressFile(path string) {
	in, err := os.Open(path)
	if err != nil {
		return
	}
	defer in.Close()
	tmp := path + ".gz.tmp"
	out, err := os.Create(tmp)
	if err != nil {
		return
	}
	w := gzip.NewWriter(out)
	if _, err := io.Copy(w, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return
	}
	if err := w.Close(); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return
	}
	_ = os.Rename(tmp, path+".gz")
	_ = os.Remove(path)
}

func (l *Logger) cleanup(today string) {
	if l.retain <= 0 || today == "" {
		return
	}
	cutoff := time.Now().AddDate(0, 0, -l.retain).Format("2006-01-02")
	entries, err := os.ReadDir(l.dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		d := dayOf(name)
		if d == "" {
			continue
		}
		if d < cutoff {
			_ = os.Remove(filepath.Join(l.dir, name))
		}
	}
	l.enforceDirCap()
}

// enforceDirCap 在没有超限时不做任何 IO；超限时按文件名（日期+序号）
// 从最旧开始删，保留当前正在写的文件。
func (l *Logger) enforceDirCap() {
	l.mu.Lock()
	capMB := l.dirCapMB
	l.mu.Unlock()
	if capMB <= 0 {
		return
	}
	limit := int64(capMB) << 20
	entries, err := os.ReadDir(l.dir)
	if err != nil {
		return
	}
	type item struct {
		path string
		size int64
	}
	files := make([]item, 0, len(entries))
	var total int64
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		files = append(files, item{filepath.Join(l.dir, e.Name()), info.Size()})
		total += info.Size()
	}
	if total <= limit || len(files) < 2 {
		return
	}
	sort.Slice(files, func(i, j int) bool { return files[i].path < files[j].path })
	for _, f := range files[:len(files)-1] {
		if total <= limit {
			return
		}
		if err := os.Remove(f.path); err == nil {
			total -= f.size
		}
	}
}

// dayOf extracts the YYYY-MM-DD date embedded in an audit file name.
func dayOf(name string) string {
	const p = "audit-"
	if !strings.HasPrefix(name, p) || len(name) < len(p)+10 {
		return ""
	}
	d := name[len(p) : len(p)+10]
	if _, err := time.Parse("2006-01-02", d); err != nil {
		return ""
	}
	return d
}

// Recent returns the newest events first.
func (l *Logger) Recent(n int) []Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	if n <= 0 || n > l.size {
		n = l.size
	}
	out := make([]Event, 0, n)
	for i := 0; i < n; i++ {
		idx := (l.head - 1 - i + l.maxKeep*2) % l.maxKeep
		if idx < 0 || idx >= l.maxKeep {
			break
		}
		out = append(out, l.ring[idx])
	}
	return out
}

// Filter narrows a query. Zero values mean "no constraint".
type Filter struct {
	Site   string
	Action string
	IP     string
	Query  string
	Since  time.Time
	Until  time.Time
	// ScoreOnly filters on the attribution marker: true = only blocks that came
	// from the accumulated score instead of a single matching rule, false = the
	// opposite, nil = no filter.
	ScoreOnly *bool
	// Lang 只对 format="pdf" 的防护报告生效（"zh" 为缺省，"en" 为英文）。
	// 它不是过滤条件，match 不使用。
	Lang string
}

func (f Filter) match(ev Event) bool {
	if f.Site != "" && ev.Site != f.Site {
		return false
	}
	if f.Action != "" && ev.Action != f.Action {
		return false
	}
	if f.ScoreOnly != nil && ev.ScoreOnly != *f.ScoreOnly {
		return false
	}
	if f.IP != "" && !strings.Contains(ev.ClientIP, f.IP) {
		return false
	}
	if !f.Since.IsZero() && ev.Time.Before(f.Since) {
		return false
	}
	if !f.Until.IsZero() && ev.Time.After(f.Until) {
		return false
	}
	if f.Query != "" {
		q := strings.ToLower(f.Query)
		hay := strings.ToLower(ev.URI + " " + ev.Msg + " " + ev.RuleID + " " + ev.UA + " " + ev.Method)
		if !strings.Contains(hay, q) {
			return false
		}
	}
	return true
}

// Query filters the in-memory ring (the newest maxEvents records).
func (l *Logger) Query(f Filter, n int) []Event {
	all := l.Recent(l.maxKeepSnapshot())
	out := make([]Event, 0, len(all))
	for _, ev := range all {
		if !f.match(ev) {
			continue
		}
		out = append(out, ev)
		if n > 0 && len(out) >= n {
			break
		}
	}
	return out
}

func (l *Logger) maxKeepSnapshot() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.maxKeep
}

// Stats returns counters.
func (l *Logger) Stats() (total, blocked, passed int64) {
	return l.total.Load(), l.blocked.Load(), l.passed.Load()
}

// Dropped reports events lost because the writer queue was full.
func (l *Logger) Dropped() int64 { return l.dropped.Load() }

// DiskFailures reports audit file open, serialization, or write failures.
// The in-memory ring remains available when durable storage is unavailable.
func (l *Logger) DiskFailures() int64 { return l.diskFailures.Load() }

// Dir reports the audit directory.
func (l *Logger) Dir() string { return l.dir }

// FileInfo describes one on-disk audit file.
type FileInfo struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
}

// Files lists audit files newest first.
func (l *Logger) Files() []FileInfo {
	entries, err := os.ReadDir(l.dir)
	if err != nil {
		return nil
	}
	out := make([]FileInfo, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if dayOf(name) == "" {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, FileInfo{Name: name, Size: info.Size()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name > out[j].Name })
	return out
}

// Export writes matching records from disk as JSONL or CSV and returns how many
// rows were written. limit <= 0 means the caller's own ceiling (100k here).
func (l *Logger) Export(w io.Writer, format string, f Filter, limit int) (int, error) {
	if limit <= 0 || limit > 1000000 {
		limit = 1000000
	}
	// §12.1：POST /api/audit/export 与旧 GET 共用这个导出入口、同一过滤
	// 口径与同一 1,000,000 条上限；format="pdf" 生成防护报告（见
	// report_pdf.go），jsonl/csv 的落盘扫描保持原样。
	if format == "pdf" {
		return l.exportPDF(w, f, limit)
	}
	files := l.Files()
	sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })

	var (
		written int
		cw      *csv.Writer
		bw      = bufio.NewWriterSize(w, 1<<16)
	)
	defer bw.Flush()
	if format == "csv" {
		cw = csv.NewWriter(bw)
		defer cw.Flush()
		_ = cw.Write([]string{"time", "site", "client_ip", "method", "uri", "status",
			"action", "score", "rule_id", "types", "msg", "ua", "latency_ms", "upstream", "score_only"})
	}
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
			line := sc.Bytes()
			var ev Event
			if err := json.Unmarshal(line, &ev); err != nil {
				continue
			}
			if !f.match(ev) {
				continue
			}
			if cw != nil {
				_ = writeCSVRow(cw, ev)
			} else {
				if _, err := bw.Write(line); err != nil {
					closeFn()
					return written, err
				}
				if err := bw.WriteByte('\n'); err != nil {
					closeFn()
					return written, err
				}
			}
			written++
			if written >= limit {
				break
			}
		}
		closeFn()
	}
	return written, nil
}

// csvSafe neutralises spreadsheet formula injection in one CSV cell.
//
// Excel and LibreOffice evaluate a cell whose first character is =, +, - or @
// (also a leading TAB or CR) as a formula, so a logged URI or User-Agent such
// as "=cmd|' /C calc'!A0" becomes a DDE payload when an operator opens the
// export. The audit ring stores request fields verbatim, therefore the export
// has to force them to text: a leading apostrophe is the conventional marker
// and is stripped by the spreadsheet on display.
func csvSafe(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r', '\n':
		return "'" + s
	}
	return s
}

// writeCSVRow writes one audit event as a CSV row.
//
// Every text column goes through csvSafe; the three integer columns (status,
// score, latency) stay bare so a spreadsheet keeps sorting and summing them.
// Keeping the field list in one place is deliberate: a column added above
// without being escaped here is a new injection surface, which
// TestExportCSVSafeEveryTextColumn catches.
func writeCSVRow(cw *csv.Writer, ev Event) error {
	return cw.Write([]string{
		csvSafe(ev.Time.Format(time.RFC3339)),
		csvSafe(ev.Site),
		csvSafe(ev.ClientIP),
		csvSafe(ev.Method),
		csvSafe(ev.URI),
		strconv.Itoa(ev.Status),
		csvSafe(ev.Action),
		strconv.Itoa(ev.Score),
		csvSafe(ev.RuleID),
		csvSafe(strings.Join(ev.Types, ",")),
		csvSafe(ev.Msg),
		csvSafe(ev.UA),
		strconv.FormatInt(ev.Latency, 10),
		csvSafe(ev.Upstream),
		strconv.FormatBool(ev.ScoreOnly),
	})
}

func openMaybeGzip(path string) (io.Reader, func(), error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, func() {}, err
	}
	if strings.HasSuffix(path, ".gz") {
		zr, err := gzip.NewReader(f)
		if err != nil {
			_ = f.Close()
			return nil, func() {}, err
		}
		return zr, func() { _ = zr.Close(); _ = f.Close() }, nil
	}
	return f, func() { _ = f.Close() }, nil
}

// Close flushes pending events.
func (l *Logger) Close() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	l.closed = true
	l.mu.Unlock()
	close(l.ch)
	l.wg.Wait()
	return nil
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + fmt.Sprintf("...(%d bytes)", len(s))
}
