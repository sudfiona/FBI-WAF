package tx

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Finding is one detection result produced by a rule or the semantic engine.
type Finding struct {
	Phase    int      `json:"phase"`
	RuleID   string   `json:"rule_id"`
	Type     string   `json:"type"`
	Severity string   `json:"severity"`
	Score    int      `json:"score"`
	Message  string   `json:"message"`
	Variable string   `json:"variable,omitempty"`
	Evidence string   `json:"evidence,omitempty"`
	Tags     []string `json:"tags,omitempty"`
	File     string   `json:"file,omitempty"`
}

// Pair is one name/value argument.
type Pair struct {
	Name  string
	Value string
	Where string // get | post | cookie | multipart | json | header
}

// Args indexes every user-controlled argument with duplicates preserved.
type Args struct {
	All []Pair
}

// Add appends one argument.
func (a *Args) Add(name, value, where string) {
	a.All = append(a.All, Pair{Name: name, Value: value, Where: where})
}

// Get returns every value for name (case-sensitive).
func (a *Args) Get(name string) []string {
	var out []string
	for _, p := range a.All {
		if p.Name == name {
			out = append(out, p.Value)
		}
	}
	return out
}

// Names returns the unique argument names.
func (a *Args) Names() []string {
	seen := map[string]struct{}{}
	var out []string
	for _, p := range a.All {
		if _, ok := seen[p.Name]; !ok {
			seen[p.Name] = struct{}{}
			out = append(out, p.Name)
		}
	}
	sort.Strings(out)
	return out
}

// Response carries the buffered upstream response for output inspection.
type Response struct {
	Status      int
	Header      http.Header
	ContentType string
	Body        []byte
	BodyCut     bool
}

// Transaction is one request/response pair travelling through the engine.
type Transaction struct {
	ID         string
	SiteID     string
	Start      time.Time
	Method     string
	Proto      string
	Scheme     string
	Host       string
	RequestURI string // path + "?" + query as received
	Path       string
	Query      string
	RawQuery   string
	RemoteIP   netip.Addr
	RemotePort string
	ServerAddr string
	TLS        *tls.ConnectionState
	Header     http.Header
	Body       []byte
	BodyCut    bool
	Args       Args
	Files      map[string][]string

	TX     map[string]string
	Score  int
	Finds  []Finding
	Status int // decision status (0 = allow, else block code)
	Action string
	RuleID string
	// ScoreOnly marks a block produced by the accumulated anomaly score rather
	// than a single matching rule. RuleID is then set to "score-only" so the
	// audit trail never needs to guess.
	ScoreOnly bool
	Msg       string

	Resp *Response

	MatchedVar    string
	MatchedVal    string
	Captures      []string
	RuleEngineOff bool
	BodyAccessOff bool
	RespAccessOff bool
	mu            sync.Mutex

	// EvalCache memoises resolved/transformed variable values per rule chain.
	EvalCache map[string][]string
	bodyStr   string
	bodyStrOK bool
}

// BodyStr returns the request body as a string, converted at most once.
func (t *Transaction) BodyStr() string {
	if !t.bodyStrOK {
		t.bodyStr = string(t.Body)
		t.bodyStrOK = true
	}
	return t.bodyStr
}

// CacheGet looks up a memoised value set.
func (t *Transaction) CacheGet(key string) ([]string, bool) {
	if t.EvalCache == nil {
		return nil, false
	}
	v, ok := t.EvalCache[key]
	return v, ok
}

// CacheSet stores a memoised value set.
func (t *Transaction) CacheSet(key string, v []string) {
	if t.EvalCache == nil {
		t.EvalCache = make(map[string][]string, 64)
	}
	t.EvalCache[key] = v
}

var txPool = sync.Pool{
	New: func() any {
		return &Transaction{
			TX:        make(map[string]string, 8),
			Files:     make(map[string][]string, 2),
			EvalCache: make(map[string][]string, 32),
		}
	},
}

// Acquire returns a pooled Transaction reset for immediate use. Call Release when done.
func Acquire() *Transaction {
	t := txPool.Get().(*Transaction)
	t.Start = time.Now()
	return t
}

// Release scrubs all per-request state and returns t to the sync.Pool.
func Release(t *Transaction) {
	if t == nil {
		return
	}
	clear(t.TX)
	clear(t.Files)
	clear(t.EvalCache)
	if cap(t.Args.All) <= 256 {
		clear(t.Args.All)
		t.Args.All = t.Args.All[:0]
	} else {
		t.Args.All = nil
	}
	if cap(t.Finds) <= 64 {
		clear(t.Finds)
		t.Finds = t.Finds[:0]
	} else {
		t.Finds = nil
	}
	t.ID = ""
	t.SiteID = ""
	t.Method = ""
	t.Proto = ""
	t.Scheme = ""
	t.Host = ""
	t.RequestURI = ""
	t.Path = ""
	t.Query = ""
	t.RawQuery = ""
	t.RemoteIP = netip.Addr{}
	t.RemotePort = ""
	t.ServerAddr = ""
	t.TLS = nil
	t.Header = nil
	t.Body = nil
	t.BodyCut = false
	t.Score = 0
	t.Status = 0
	t.Action = ""
	t.RuleID = ""
	t.ScoreOnly = false
	t.Msg = ""
	t.Resp = nil
	t.MatchedVar = ""
	t.MatchedVal = ""
	t.Captures = nil
	t.RuleEngineOff = false
	t.BodyAccessOff = false
	t.RespAccessOff = false
	t.bodyStr = ""
	t.bodyStrOK = false
	txPool.Put(t)
}

// New builds an empty transaction.
func New() *Transaction {
	return &Transaction{
		TX:    map[string]string{},
		Files: map[string][]string{},
		Start: time.Now(),
	}
}

type randPoolShard struct {
	mu  sync.Mutex
	buf [4096]byte
	pos int
}

var (
	idRandShards [16]randPoolShard
	idShardSeq   uint32
)

func fillRand10(dst []byte) {
	// Amortize crypto/rand OS syscalls across 409 UUIDs per shard while staying
	// 100% backed by OS CSPRNG entropy.
	idx := (time.Now().Nanosecond() >> 4) & 15
	sh := &idRandShards[idx]
	sh.mu.Lock()
	if sh.pos == 0 || sh.pos+10 > len(sh.buf) {
		if _, err := rand.Read(sh.buf[:]); err != nil {
			sh.mu.Unlock()
			panic("request ID entropy unavailable")
		}
		sh.pos = 0
	}
	copy(dst, sh.buf[sh.pos:sh.pos+10])
	sh.pos += 10
	sh.mu.Unlock()
}

const hexDigits = "0123456789abcdef"

// NewID returns an RFC 9562 UUIDv7 identifier with cryptographic random bits.
func NewID() string {
	var b [16]byte
	fillRand10(b[6:])
	ms := uint64(time.Now().UnixMilli())
	for i := 5; i >= 0; i-- {
		b[i] = byte(ms)
		ms >>= 8
	}
	b[6] = (b[6] & 0x0f) | 0x70
	b[8] = (b[8] & 0x3f) | 0x80
	var out [36]byte
	out[8] = '-'
	out[13] = '-'
	out[18] = '-'
	out[23] = '-'
	writeHex := func(dst []byte, src []byte) {
		for i, v := range src {
			dst[i*2] = hexDigits[v>>4]
			dst[i*2+1] = hexDigits[v&0x0f]
		}
	}
	writeHex(out[0:8], b[0:4])
	writeHex(out[9:13], b[4:6])
	writeHex(out[14:18], b[6:8])
	writeHex(out[19:23], b[8:10])
	writeHex(out[24:36], b[10:16])
	_ = idShardSeq
	return string(out[:])
}

// AddFinding records a detection and folds its score into the total.
func (t *Transaction) AddFinding(f Finding) {
	t.mu.Lock()
	t.Finds = append(t.Finds, f)
	t.Score += f.Score
	t.mu.Unlock()
}

// DiscardFindingsFrom removes partial detector output after a recovered panic.
// It keeps score and finding state consistent for the remaining detectors.
func (t *Transaction) DiscardFindingsFrom(index int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if index < 0 || index >= len(t.Finds) {
		return
	}
	for _, f := range t.Finds[index:] {
		t.Score -= f.Score
	}
	t.Finds = t.Finds[:index]
}

// SetTX writes a transaction variable.
func (t *Transaction) SetTX(k, v string) {
	t.mu.Lock()
	t.TX[strings.ToLower(k)] = v
	t.mu.Unlock()
}

// GetTX reads a transaction variable.
func (t *Transaction) GetTX(k string) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.TX[strings.ToLower(k)]
}

// MaxScore returns the highest scoring finding.
func (t *Transaction) MaxScore() int {
	best := 0
	for _, f := range t.Finds {
		if f.Score > best {
			best = f.Score
		}
	}
	return best
}

// PhaseScore sums the findings recorded for the phases in [lo, hi]. The engine
// uses it so that an outbound (phase 4) finding cannot inflate the inbound
// (phase 1-2) decision: the two stages have their own thresholds.
func (t *Transaction) PhaseScore(lo, hi int) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	total := 0
	for _, f := range t.Finds {
		if f.Phase >= lo && f.Phase <= hi {
			total += f.Score
		}
	}
	return total
}

// Findings returns a copy of the recorded findings.
func (t *Transaction) Findings() []Finding {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]Finding, len(t.Finds))
	copy(out, t.Finds)
	return out
}

// TypeList returns distinct detection types.
func (t *Transaction) TypeList() []string {
	seen := map[string]struct{}{}
	var out []string
	for _, f := range t.Finds {
		if _, ok := seen[f.Type]; !ok && f.Type != "" {
			seen[f.Type] = struct{}{}
			out = append(out, f.Type)
		}
	}
	sort.Strings(out)
	return out
}

// ClientIP returns the effective client address.
func ClientIP(r *http.Request, header string, trusted []netip.Prefix) netip.Addr {
	val := ""
	// 只有直连对端在 trusted_proxies 里时才采信代理头，否则一律用 TCP 对端地址，
	// 避免 X-Forwarded-For 伪造绕过 ACL / CC / 审计（17.4：XFF 从右往左取第一个非可信地址）。
	if header != "" && PeerTrusted(r, trusted) {
		if h := r.Header.Get(header); h != "" {
			if strings.EqualFold(header, "X-Forwarded-For") {
				parts := strings.Split(h, ",")
				for i := len(parts) - 1; i >= 0; i-- {
					cand := strings.TrimSpace(parts[i])
					if cand == "" {
						continue
					}
					if a, ok := parseAddrLoose(cand); ok {
						if !addrInPrefixes(a, trusted) {
							return a
						}
						val = a.String() // fallback if all hops are trusted
					}
				}
			} else {
				val = strings.TrimSpace(strings.Split(h, ",")[0])
			}
		}
	}
	if val == "" {
		val = r.RemoteAddr
	}
	if ap, err := netip.ParseAddrPort(val); err == nil {
		return ap.Addr().Unmap()
	}
	if a, err := netip.ParseAddr(val); err == nil {
		return a.Unmap()
	}
	host, _, err := net.SplitHostPort(val)
	if err == nil {
		if a, err2 := netip.ParseAddr(host); err2 == nil {
			return a.Unmap()
		}
	}
	return netip.Addr{}
}

// PeerTrusted reports whether the direct peer of r is inside one of the trusted proxy prefixes.
func parseAddrLoose(raw string) (netip.Addr, bool) {
	if ap, err := netip.ParseAddrPort(raw); err == nil {
		return ap.Addr().Unmap(), true
	}
	if a, err := netip.ParseAddr(raw); err == nil {
		return a.Unmap(), true
	}
	if host, _, err := net.SplitHostPort(raw); err == nil {
		if a, aerr := netip.ParseAddr(host); aerr == nil {
			return a.Unmap(), true
		}
	}
	return netip.Addr{}, false
}

func addrInPrefixes(addr netip.Addr, trusted []netip.Prefix) bool {
	u := addr.Unmap()
	for _, p := range trusted {
		if p.Contains(u) {
			return true
		}
	}
	return false
}

func PeerTrusted(r *http.Request, trusted []netip.Prefix) bool {
	if len(trusted) == 0 {
		return false
	}
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		host, _, herr := net.SplitHostPort(r.RemoteAddr)
		if herr != nil {
			host = r.RemoteAddr
		}
		a, aerr := netip.ParseAddr(host)
		if aerr != nil {
			return false
		}
		peer = netip.AddrPortFrom(a.Unmap(), 0)
	}
	addr := peer.Addr().Unmap()
	for _, p := range trusted {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// replayBody replays the inspection prefix, including the lookahead byte, then
// streams the unread payload. Closing it also releases the original request body.
type replayBody struct {
	io.Reader
	source io.Closer
	once   sync.Once
	err    error
}

func (b *replayBody) Close() error {
	b.once.Do(func() { b.err = b.source.Close() })
	return b.err
}

// Populate fills the transaction from an http.Request. Only bodyLimit+1 bytes
// are read for inspection; r.Body still supplies the complete original payload.
func (t *Transaction) Populate(r *http.Request, siteID, proxyHeader string, trusted []netip.Prefix, bodyLimit int) error {
	t.SiteID = siteID
	t.Method = r.Method
	t.Proto = r.Proto
	t.Scheme = "http"
	if r.TLS != nil {
		t.Scheme = "https"
		t.TLS = r.TLS
	}
	t.Host = r.Host
	t.RequestURI = r.RequestURI
	u, err := url.ParseRequestURI(r.RequestURI)
	if err == nil {
		t.Path = u.Path
		t.Query = u.RawQuery
		t.RawQuery = r.URL.RawQuery
	} else {
		t.Path = r.URL.Path
		t.Query = r.URL.RawQuery
	}
	if t.Path == "" {
		t.Path = "/"
	}
	t.Header = r.Header.Clone()
	t.RemoteIP = ClientIP(r, proxyHeader, trusted)
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		t.RemotePort = fmt.Sprint(ap.Port())
	}
	t.ServerAddr = r.Host

	// Query arguments.
	if q, err := url.ParseQuery(r.URL.RawQuery); err == nil {
		for k, vs := range q {
			for _, v := range vs {
				t.Args.Add(k, v, "get")
			}
		}
	}
	// Cookies.
	for _, c := range r.Cookies() {
		t.Args.Add(c.Name, c.Value, "cookie")
	}

	// Body.
	if r.Body != nil && r.Body != http.NoBody && bodyLimit > 0 {
		original := r.Body
		buf, err := io.ReadAll(io.LimitReader(original, int64(bodyLimit)+1))
		// Preserve the lookahead byte as well as the inspection prefix. Replacing
		// the body with t.Body here would silently truncate legitimate uploads.
		r.Body = &replayBody{Reader: io.MultiReader(bytes.NewReader(buf), original), source: original}
		if err != nil {
			_ = r.Body.Close()
			return err
		}
		t.SetTX("body_limit", strconv.Itoa(bodyLimit))
		if len(buf) > bodyLimit {
			buf = buf[:bodyLimit]
			t.BodyCut = true
			t.SetTX("body_cut", "1")
			t.SetTX("body_truncated", "true")
			t.SetTX("request_diagnostic", fmt.Sprintf("body_truncated request_body_limit body_cut=1 body_limit=%d", bodyLimit))
		}
		t.Body = buf
		t.parseBody(r)
	}
	return nil
}

func (t *Transaction) parseBody(r *http.Request) {
	if len(t.Body) == 0 {
		return
	}
	ct := r.Header.Get("Content-Type")
	mt, params, err := mime.ParseMediaType(ct)
	if err != nil {
		mt = strings.ToLower(strings.TrimSpace(strings.Split(ct, ";")[0]))
	}
	switch {
	case strings.HasPrefix(mt, "multipart/form-data"):
		boundary := params["boundary"]
		if boundary == "" {
			if _, p, err2 := mime.ParseMediaType(ct); err2 == nil {
				boundary = p["boundary"]
			}
		}
		if boundary == "" {
			t.Args.Add("__raw_body", string(t.Body), "post")
			return
		}
		mr := multipart.NewReader(bytes.NewReader(t.Body), boundary)
		for {
			part, err := mr.NextPart()
			if err != nil {
				break
			}
			name := part.FormName()
			fn := inspectionFilename(part)
			data, _ := io.ReadAll(io.LimitReader(part, 1<<20))
			if fn != "" {
				t.Files[name] = append(t.Files[name], fn)
				t.Args.Add(name, fn, "multipart")
			} else {
				t.Args.Add(name, string(data), "multipart")
			}
			_ = part.Close()
		}
	case strings.Contains(mt, "x-www-form-urlencoded"):
		if q, err := url.ParseQuery(string(t.Body)); err == nil {
			for k, vs := range q {
				for _, v := range vs {
					t.Args.Add(k, v, "post")
				}
			}
		} else {
			t.Args.Add("__raw_body", string(t.Body), "post")
		}
	case strings.Contains(mt, "json") || strings.Contains(string(t.Body), "{"):
		t.walkJSON(string(t.Body))
	case strings.Contains(mt, "xml"):
		t.Args.Add("__xml_body", string(t.Body), "post")
	default:
		t.Args.Add("__raw_body", string(t.Body), "post")
	}
}

// walkJSON flattens a JSON document into name/value arguments (depth-limited).
func (t *Transaction) walkJSON(s string) {
	dec := newJSONFlattener(t)
	dec.walk(s, 0)
	if len(t.Args.All) == 0 {
		t.Args.Add("__raw_body", s, "post")
	}
}

// ParamCount returns how many arguments were extracted.
func (t *Transaction) ParamCount() int { return len(t.Args.All) }

// HeaderString renders request headers for logs.
func (t *Transaction) HeaderString(keys ...string) string {
	var b strings.Builder
	for _, k := range keys {
		if v := t.Header.Get(k); v != "" {
			fmt.Fprintf(&b, "%s: %s\n", k, v)
		}
	}
	return b.String()
}
