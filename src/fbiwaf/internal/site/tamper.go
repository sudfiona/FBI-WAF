package site

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// TamperVerdict 是网页防篡改的判定结果。
type TamperVerdict int

const (
	// TamperOK 指纹与基线一致。
	TamperOK TamperVerdict = iota
	// TamperModified 指纹与基线不一致（疑似被植入后门/挂马）。
	TamperModified
	// TamperNew 基线中不存在该路径，按"待批准"处理（首次抓取）。
	TamperNew
	// TamperSkipped 不适用（压缩响应、非文本、超限）。
	TamperSkipped
)

func (v TamperVerdict) String() string {
	switch v {
	case TamperOK:
		return "ok"
	case TamperModified:
		return "modified"
	case TamperNew:
		return "new"
	default:
		return "skipped"
	}
}

// Tamper 维护"路径 → sha256"基线，并持久化到磁盘。
//
// commitMu 串行化审批；mu 仅保护已提交的内存快照，不跨磁盘 IO 持有。
// 每个文件应只由一个运行实例管理；不提供跨进程文件锁。
type Tamper struct {
	commitMu sync.Mutex
	mu       sync.RWMutex
	file     string
	base     map[string]string
}

const (
	maxTamperBytes   = 16 << 20
	maxTamperEntries = 100000
	maxTamperPath    = 4096
)

// OpenTamper 载入（或初始化）基线文件。文件不存在不算错误。
func OpenTamper(file string) (*Tamper, error) {
	t := &Tamper{file: file, base: map[string]string{}}
	f, err := os.Open(file)
	if err != nil {
		if os.IsNotExist(err) {
			return t, nil
		}
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > maxTamperBytes {
		return nil, fmt.Errorf("invalid tamper baseline file or size (max %d bytes)", maxTamperBytes)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxTamperBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxTamperBytes {
		return nil, fmt.Errorf("tamper baseline exceeds %d bytes", maxTamperBytes)
	}
	if !utf8.Valid(raw) {
		return nil, fmt.Errorf("tamper baseline must be UTF-8")
	}
	// Decode entries individually so duplicate paths cannot silently overwrite.
	d := json.NewDecoder(bytes.NewReader(raw))
	start, err := d.Token()
	if err != nil || start != json.Delim('{') {
		return nil, fmt.Errorf("tamper baseline must be a JSON object")
	}
	for d.More() {
		key, err := d.Token()
		if err != nil {
			return nil, err
		}
		path, ok := key.(string)
		if !ok || !validTamperPath(path) {
			return nil, fmt.Errorf("invalid tamper baseline path")
		}
		if _, exists := t.base[path]; exists {
			return nil, fmt.Errorf("duplicate tamper baseline path")
		}
		if len(t.base) >= maxTamperEntries {
			return nil, fmt.Errorf("tamper baseline exceeds %d entries", maxTamperEntries)
		}
		var hash string
		if err := d.Decode(&hash); err != nil {
			return nil, err
		}
		decoded, err := hex.DecodeString(hash)
		if err != nil || len(decoded) != sha256.Size {
			return nil, fmt.Errorf("invalid tamper baseline SHA-256")
		}
		t.base[path] = strings.ToLower(hash)
	}
	if _, err := d.Token(); err != nil {
		return nil, err
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, fmt.Errorf("trailing content in tamper baseline")
	}
	return t, nil
}

func validTamperPath(path string) bool {
	if len(path) == 0 || len(path) > maxTamperPath || path[0] != '/' || !utf8.ValidString(path) {
		return false
	}
	for _, r := range path {
		if unicode.IsControl(r) || r == '\\' {
			return false
		}
	}
	for _, part := range strings.Split(path, "/") {
		if part == "." || part == ".." {
			return false
		}
	}
	return true
}

// Check 判定一个响应体是否与基线一致。
// compressed=true 时无法校验（上游压缩后内容不可比），返回 TamperSkipped。
func (t *Tamper) Check(path string, body []byte, compressed bool) TamperVerdict {
	if compressed {
		return TamperSkipped
	}
	sum := sha256.Sum256(body)
	want, ok := t.lookup(path)
	if !ok {
		return TamperNew
	}
	if want == hex.EncodeToString(sum[:]) {
		return TamperOK
	}
	return TamperModified
}

func (t *Tamper) lookup(path string) (string, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	v, ok := t.base[path]
	return v, ok
}

// Approve 把当前内容登记为基线并立即落盘。
func (t *Tamper) Approve(path string, body []byte) error {
	if !validTamperPath(path) {
		return fmt.Errorf("invalid tamper baseline path")
	}
	sum := sha256.Sum256(body)
	t.commitMu.Lock()
	defer t.commitMu.Unlock()
	snapshot := t.Snapshot()
	if _, exists := snapshot[path]; !exists && len(snapshot) >= maxTamperEntries {
		return fmt.Errorf("tamper baseline exceeds %d entries", maxTamperEntries)
	}
	snapshot[path] = hex.EncodeToString(sum[:])
	if err := t.save(snapshot); err != nil {
		return err
	}
	t.mu.Lock()
	t.base = snapshot
	t.mu.Unlock()
	return nil
}

// Snapshot 返回基线副本，供管理台展示。
func (t *Tamper) Snapshot() map[string]string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make(map[string]string, len(t.base))
	for k, v := range t.base {
		out[k] = v
	}
	return out
}

// Len 返回基线条目数，用于启动日志与健康检查。
func (t *Tamper) Len() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.base)
}

// save 在同目录写入、Sync、Close 后 rename；任何 rename 前的错误保留旧文件。
// os.Rename 的替换原子性依赖 OS/文件系统，Windows 不保证原子替换。
// 不同步父目录，因此不承诺断电后目录项持久性。
func (t *Tamper) save(snapshot map[string]string) error {
	raw, err := json.MarshalIndent(snapshot, "", "  ")
	if err != nil {
		return err
	}
	if len(raw) > maxTamperBytes {
		return fmt.Errorf("tamper baseline exceeds %d bytes", maxTamperBytes)
	}
	if err := os.MkdirAll(filepath.Dir(t.file), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(t.file), ".tamper-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, t.file)
}

// ApproveBaseline 供管理接口调用：为指定站点登记某个路径的基线内容。
func (r *Runtime) ApproveBaseline(siteID, path string, body []byte) error {
	// A reload reopens baseline objects. Keep approvals from targeting an old
	// object while the newly published object holds a stale snapshot.
	r.reloadMu.Lock()
	defer r.reloadMu.Unlock()
	for _, s := range r.Sites() {
		if s.Cfg.ID != siteID && s.Cfg.Name != siteID {
			continue
		}
		if s.tamper == nil {
			return errNoTamper
		}
		if err := s.tamper.Approve(path, body); err != nil {
			return err
		}
		if r.tamperRestore != nil {
			r.tamperRestore.Store(s.Cfg.ID, path, s.tamper.Snapshot()[path], "", body)
		}
		return nil
	}
	return errNoSite
}

type tamperError string

func (e tamperError) Error() string { return string(e) }

const (
	errNoTamper = tamperError("站点未启用防篡改 (tamper=false)")
	errNoSite   = tamperError("站点不存在")
)

// dataDir 返回数据目录（基线、证书等），默认 ./data。
// 商业部署时通过 FBIWAF_DATA_DIR 指到独立分区，便于备份与权限隔离。
func dataDir() string {
	if d := strings.TrimSpace(os.Getenv("FBIWAF_DATA_DIR")); d != "" {
		return d
	}
	return "data"
}

// tamperFileName binds storage to the stable site ID without lossy sanitizing.
func tamperFileName(siteID string) string {
	sum := sha256.Sum256([]byte(siteID))
	return "tamper-site-" + hex.EncodeToString(sum[:]) + ".json"
}

// safeFileName 把站点名规整成安全文件名，避免路径穿越与非法字符。
func safeFileName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return "default"
	}
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '-' || r == '_' || r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	return b.String()
}
