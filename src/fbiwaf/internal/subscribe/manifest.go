// Package subscribe models the rule-subscription side of FBI-WAF: the manifest
// format the online updater consumes, strict validation of that format,
// version ordering, and Ed25519 signature verification.
//
// The wire format is fixed by docs/API-CONTRACT.md §9:
//
//	{
//	  "version": "2026.12.14-1",
//	  "generatedAt": "2026-12-14T12:00:00Z",
//	  "channel": "stable",
//	  "items": [
//	    {"id":"rules-20-attack","kind":"rules","url":"rules/20-attack.conf","sha256":"<64 hex>","size":2048}
//	  ],
//	  "signature": "<base64 Ed25519 over the canonical JSON without signature>"
//	}
//
// Parsing is deliberately strict: unknown keys, missing keys, malformed
// versions, bad digests and duplicated ids are all errors. A feed that does
// not validate must never reach the updater's staging area, because the
// updater treats a validated manifest as the whole truth about a version.
package subscribe

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Kind is the category a subscription item belongs to. All kinds travel
// through the same download/verify/replace path; the kind only tells the host
// program which subsystem reloads the file afterwards.
type Kind string

const (
	// KindRules are ModSecurity-style SecRule files.
	KindRules Kind = "rules"
	// KindSemantic is the semantic-engine feature/tuning data.
	KindSemantic Kind = "semantic"
	// KindBlacklist is the IP/UA/URL list bundle. The contract spells this
	// kind "lists"; both spellings are accepted on input, "blacklist" is the
	// canonical output form used by this implementation's own feeds.
	KindBlacklist Kind = "blacklist"
	// KindChallenge is the human-verification challenge bank.
	KindChallenge Kind = "challenge"
)

// DefaultChannel is used when a manifest omits "channel".
const DefaultChannel = "stable"

// Kinds lists every accepted kind, in a stable order.
var Kinds = []Kind{KindRules, KindSemantic, KindBlacklist, KindChallenge}

// Valid reports whether k is one of the four canonical kinds.
func (k Kind) Valid() bool {
	switch k {
	case KindRules, KindSemantic, KindBlacklist, KindChallenge:
		return true
	}
	return false
}

// ParseKind accepts the canonical spellings plus the "lists" alias from the
// published contract.
func ParseKind(s string) (Kind, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "rules":
		return KindRules, nil
	case "semantic":
		return KindSemantic, nil
	case "blacklist", "lists", "list":
		return KindBlacklist, nil
	case "challenge":
		return KindChallenge, nil
	}
	return "", fmt.Errorf("kind %q 非法（只接受 rules/semantic/blacklist/lists/challenge）", s)
}

// Item is one file in the subscription.
type Item struct {
	ID     string `json:"id"`
	Kind   Kind   `json:"kind"`
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Manifest is the whole subscription listing.
type Manifest struct {
	Version     string    `json:"version"`
	GeneratedAt time.Time `json:"generatedAt"`
	Channel     string    `json:"channel"`
	Items       []Item    `json:"items"`
	// Signature is the base64 Ed25519 signature over CanonicalJSON of this
	// document with the signature member removed. Empty means unsigned.
	Signature string `json:"signature,omitempty"`
}

// Limits applied by Validate. They are exported so the CLI can explain them.
const (
	// MaxItems caps one manifest. 4096 files is far beyond any real feed and
	// keeps a hostile manifest from turning into memory pressure.
	MaxItems = 4096
	// MaxItemSize caps one downloaded file (64 MiB).
	MaxItemSize = 64 << 20
	// MinItemSize rejects empty files: an empty rule file is always a bug.
	MinItemSize = 1
)

var (
	reVersion = regexp.MustCompile(`^(\d{4})\.(\d{2})\.(\d{2})-(\d{1,4})$`)
	reID      = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	reSHA256  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// rawManifest mirrors Manifest with pointers so that a missing key is
// distinguishable from a zero value.
type rawManifest struct {
	Version     *string   `json:"version"`
	GeneratedAt *string   `json:"generatedAt"`
	Channel     *string   `json:"channel"`
	Items       []rawItem `json:"items"`
	Signature   *string   `json:"signature"`
}

type rawItem struct {
	ID     *string `json:"id"`
	Kind   *string `json:"kind"`
	URL    *string `json:"url"`
	SHA256 *string `json:"sha256"`
	Size   *int64  `json:"size"`
}

// ParseManifest decodes and validates a manifest. It returns every problem it
// found, not just the first one, so an operator can fix a feed in one pass.
func ParseManifest(b []byte) (*Manifest, error) {
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) == 0 {
		return nil, errors.New("manifest: 内容为空")
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	var raw rawManifest
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("manifest: JSON 解析失败: %w", err)
	}
	// Reject trailing garbage such as a second JSON document.
	if dec.More() {
		return nil, errors.New("manifest: JSON 之后存在多余内容")
	}

	var errs []string
	m := &Manifest{Channel: DefaultChannel}

	switch {
	case raw.Version == nil:
		errs = append(errs, "缺少字段 version")
	default:
		v := strings.TrimSpace(*raw.Version)
		if err := ValidateVersion(v); err != nil {
			errs = append(errs, err.Error())
		}
		m.Version = v
	}

	switch {
	case raw.GeneratedAt == nil:
		errs = append(errs, "缺少字段 generatedAt")
	default:
		s := strings.TrimSpace(*raw.GeneratedAt)
		t, err := time.Parse(time.RFC3339, s)
		if err != nil {
			errs = append(errs, fmt.Sprintf("generatedAt 不是 RFC3339 时间: %q", s))
		} else {
			m.GeneratedAt = t
		}
	}

	if raw.Channel != nil {
		ch := strings.TrimSpace(*raw.Channel)
		if !regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`).MatchString(ch) {
			errs = append(errs, fmt.Sprintf("channel %q 非法（小写字母开头，允许字母数字下划线连字符，最长 32）", ch))
		} else {
			m.Channel = ch
		}
	}

	if raw.Signature != nil {
		m.Signature = strings.TrimSpace(*raw.Signature)
	}

	if len(raw.Items) == 0 {
		errs = append(errs, "缺少字段 items 或列表为空")
	}
	if len(raw.Items) > MaxItems {
		errs = append(errs, fmt.Sprintf("items 数量 %d 超过上限 %d", len(raw.Items), MaxItems))
	}

	seen := make(map[string]bool, len(raw.Items))
	for idx, ri := range raw.Items {
		where := fmt.Sprintf("items[%d]", idx)
		var it Item

		if ri.ID == nil {
			errs = append(errs, where+": 缺少字段 id")
		} else {
			id := strings.TrimSpace(*ri.ID)
			if !reID.MatchString(id) {
				errs = append(errs, fmt.Sprintf("%s: id %q 非法（允许小写字母、数字、点、下划线、连字符，最长 64）", where, id))
			} else if seen[id] {
				errs = append(errs, fmt.Sprintf("%s: id %q 重复", where, id))
			} else {
				seen[id] = true
			}
			it.ID = id
		}

		if ri.Kind == nil {
			errs = append(errs, where+": 缺少字段 kind")
		} else {
			k, kerr := ParseKind(*ri.Kind)
			if kerr != nil {
				errs = append(errs, where+": "+kerr.Error())
			}
			it.Kind = k
		}

		if ri.URL == nil {
			errs = append(errs, where+": 缺少字段 url")
		} else {
			src := strings.TrimSpace(*ri.URL)
			if err := ValidateRef(src); err != nil {
				errs = append(errs, fmt.Sprintf("%s: %v", where, err))
			}
			it.URL = src
		}

		if ri.SHA256 == nil {
			errs = append(errs, where+": 缺少字段 sha256")
		} else {
			sum := strings.TrimSpace(*ri.SHA256)
			if !reSHA256.MatchString(sum) {
				errs = append(errs, fmt.Sprintf("%s: sha256 必须是 64 位小写十六进制", where))
			}
			it.SHA256 = sum
		}

		if ri.Size == nil {
			errs = append(errs, where+": 缺少字段 size")
		} else if *ri.Size < MinItemSize || *ri.Size > MaxItemSize {
			errs = append(errs, fmt.Sprintf("%s: size %d 超出允许范围 [%d,%d]", where, *ri.Size, MinItemSize, MaxItemSize))
		} else {
			it.Size = *ri.Size
		}

		m.Items = append(m.Items, it)
	}

	if len(errs) > 0 {
		return nil, fmt.Errorf("manifest 校验失败（%d 处）: %s", len(errs), strings.Join(errs, "; "))
	}
	return m, nil
}

// ValidateVersion checks the "日期-当日序号" naming contract, e.g.
// "2026.12.14-1". The date part must be a real calendar date.
func ValidateVersion(v string) error {
	m := reVersion.FindStringSubmatch(v)
	if m == nil {
		return fmt.Errorf("version %q 不符合 YYYY.MM.DD-N 格式", v)
	}
	date := m[1] + "-" + m[2] + "-" + m[3]
	if _, err := time.Parse("2006-01-02", date); err != nil {
		return fmt.Errorf("version %q 的日期部分不是有效日期", v)
	}
	return nil
}

// ValidateSource validates the manifest source itself: http(s) URL, file://
// URL or an absolute local path.
func ValidateSource(src string) error {
	if strings.TrimSpace(src) == "" {
		return errors.New("地址为空")
	}
	if strings.ContainsRune(src, '\x00') {
		return errors.New("地址含 NUL 字节")
	}
	if IsAbsoluteSourcePath(src) {
		return nil
	}
	u, err := url.Parse(src)
	if err != nil {
		return fmt.Errorf("无法解析: %v", err)
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		if u.Host == "" {
			return fmt.Errorf("%q 缺少主机名", src)
		}
		return nil
	case "file":
		if u.Path == "" {
			return fmt.Errorf("file URL %q 缺少路径", src)
		}
		return nil
	case "":
		return fmt.Errorf("%q 既不是 http(s)/file URL，也不是绝对路径", src)
	default:
		return fmt.Errorf("协议 %q 不受支持（只接受 http/https/file 或绝对路径）", u.Scheme)
	}
}

// ValidateRef validates one item url. Unlike the manifest source it may be
// relative (resolved against the manifest location), but it must not be able to
// climb out of the feed with "..".
func ValidateRef(ref string) error {
	if ref == "" {
		return errors.New("url 为空")
	}
	if strings.Contains(ref, "\x00") {
		return errors.New("url 含 NUL 字节")
	}
	if IsAbsoluteSourcePath(ref) {
		return nil
	}
	u, err := url.Parse(ref)
	if err != nil {
		return fmt.Errorf("url 无法解析: %v", err)
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		if u.Host == "" {
			return fmt.Errorf("url %q 缺少主机名", ref)
		}
		return nil
	case "file":
		if u.Path == "" {
			return fmt.Errorf("file url %q 缺少路径", ref)
		}
		return nil
	case "":
		// Relative reference or absolute filesystem path.
		clean := path.Clean(strings.ReplaceAll(u.Path, `\`, "/"))
		if clean == ".." || strings.HasPrefix(clean, "../") {
			return fmt.Errorf("url %q 越出了订阅目录", ref)
		}
		return nil
	default:
		return fmt.Errorf("url 协议 %q 不受支持", u.Scheme)
	}
}

// CompareVersion orders two version strings; -1 when a < b, 0 when equal,
// +1 when a > b. Both inputs must already be valid.
func CompareVersion(a, b string) int {
	pa := parseVersion(a)
	pb := parseVersion(b)
	if pa.date != pb.date {
		if pa.date < pb.date {
			return -1
		}
		return 1
	}
	switch {
	case pa.seq < pb.seq:
		return -1
	case pa.seq > pb.seq:
		return 1
	}
	return 0
}

type versionParts struct {
	date string
	seq  int
}

func parseVersion(v string) versionParts {
	m := reVersion.FindStringSubmatch(v)
	if m == nil {
		return versionParts{}
	}
	seq := 0
	for _, c := range m[4] {
		seq = seq*10 + int(c-'0')
	}
	return versionParts{date: m[1] + m[2] + m[3], seq: seq}
}

// KindByID indexes items by id.
func (m *Manifest) KindByID(id string) (Kind, bool) {
	for _, it := range m.Items {
		if it.ID == id {
			return it.Kind, true
		}
	}
	return "", false
}

// IDs returns item ids in sorted order, which keeps logs and tests stable.
func (m *Manifest) IDs() []string {
	out := make([]string, 0, len(m.Items))
	for _, it := range m.Items {
		out = append(out, it.ID)
	}
	sort.Strings(out)
	return out
}

// LocalName maps an item id to the file name used inside a version directory.
// The id grammar makes this a plain file name; the guard below is a belt and
// braces check against a future grammar change.
func (i Item) LocalName() string {
	clean := path.Base(i.ID)
	if clean != i.ID || clean == "." || clean == ".." {
		return ""
	}
	return clean
}
