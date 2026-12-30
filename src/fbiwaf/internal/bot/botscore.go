package bot

import (
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// RiskPolicy configures multi-signal Bot Risk Scoring (0..100) and ATO Credential Stuffing Shield.
type RiskPolicy struct {
	Enabled             bool     `json:"enabled"`
	ObserveOnly         bool     `json:"observe_only,omitempty"`
	ChallengeScore      int      `json:"challenge_score,omitempty"`       // default: 55
	BlockScore          int      `json:"block_score,omitempty"`           // default: 85
	ATOEnabled          bool     `json:"ato_enabled,omitempty"`           // Account Takeover / Credential Stuffing defense
	LoginPaths          []string `json:"login_paths,omitempty"`           // default: ["/login","/api/login","/signin","/oauth/token","/wp-login.php"]
	SprayAccountsPerIP  int      `json:"spray_accounts_per_ip,omitempty"` // unique accounts tried by 1 IP in 5m (default: 6)
	StuffIPsPerAccount  int      `json:"stuff_ips_per_account,omitempty"` // unique IPs targeting 1 account in 5m (default: 8)
}

// RiskResult is the output of EvaluateRisk.
type RiskResult struct {
	Score   int      `json:"score"`   // 0 (verified human) .. 100 (certain automated bot)
	Action  string   `json:"action"`  // allow | observe | challenge | block
	Reasons []string `json:"reasons,omitempty"`
}

// ATOResult is the output of CheckLoginAttempt.
type ATOResult struct {
	Triggered bool   `json:"triggered"`
	Kind      string `json:"kind,omitempty"` // password_spray | credential_stuffing
	Action    string `json:"action,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

const (
	atoShards       = 16
	atoShardMask    = atoShards - 1
	maxATOWindows   = 2048 // per shard -> 32,768 total
	maxSetPerKey    = 64
	atoWindowSecond = 300 // 5-minute sliding window
)

type atoWindow struct {
	started int64
	last    int64
	items   map[string]struct{}
}

type atoShard struct {
	mu      sync.Mutex
	byIP    map[string]*atoWindow // IP -> distinct accounts attempted (password spray)
	byAcct  map[string]*atoWindow // account -> distinct IPs attempting (credential stuffing)
	lastGC  int64
}

// RiskEngine combines multi-signal Bot Risk Scoring (0..100) with 16-shard ATO defense.
type RiskEngine struct {
	mu         sync.RWMutex
	policy     RiskPolicy
	shards     [atoShards]atoShard
	scored     atomic.Int64
	challenged atomic.Int64
	blocked    atomic.Int64
	atoBlocked atomic.Int64
}

// NewRiskEngine creates a multi-signal Bot Risk & ATO engine.
func NewRiskEngine(p RiskPolicy) *RiskEngine {
	e := &RiskEngine{}
	e.SetPolicy(p)
	nowSec := time.Now().Unix()
	for i := range e.shards {
		e.shards[i] = atoShard{
			byIP:   make(map[string]*atoWindow),
			byAcct: make(map[string]*atoWindow),
			lastGC: nowSec,
		}
	}
	return e
}

func normalizeRiskPolicy(p RiskPolicy) RiskPolicy {
	if p.ChallengeScore <= 0 {
		p.ChallengeScore = 55
	}
	if p.BlockScore <= 0 {
		p.BlockScore = 85
	}
	if p.BlockScore < p.ChallengeScore {
		p.BlockScore = p.ChallengeScore
	}
	if len(p.LoginPaths) == 0 {
		p.LoginPaths = []string{"/login", "/api/login", "/api/v1/login", "/signin", "/oauth/token", "/wp-login.php"}
	}
	if p.SprayAccountsPerIP <= 0 {
		p.SprayAccountsPerIP = 6
	}
	if p.StuffIPsPerAccount <= 0 {
		p.StuffIPsPerAccount = 8
	}
	return p
}

// SetPolicy updates bot scoring & ATO thresholds live.
func (e *RiskEngine) SetPolicy(p RiskPolicy) {
	e.mu.Lock()
	e.policy = normalizeRiskPolicy(p)
	e.mu.Unlock()
}

// Policy returns active policy.
func (e *RiskEngine) Policy() RiskPolicy {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.policy
}

var headlessTokens = []string{
	"headlesschrome", "puppeteer", "playwright", "selenium", "webdriver",
	"phantomjs", "slimerjs", "casperjs", "nightmare", "cypress",
}

var cliBotTokens = []string{
	"python-requests", "python-urllib", "aiohttp", "httpx", "scrapy",
	"go-http-client", "curl/", "wget/", "libwww-perl", "java/", "okhttp",
	"sqlmap", "nikto", "nuclei", "gobuster", "ffuf", "dirbuster", "masscan", "zgrab", "nmap",
}

// EvaluateRisk computes a 0..100 Bot Risk Score from multi-layer HTTP/TLS signals.
func (e *RiskEngine) EvaluateRisk(req *http.Request, verifiedHuman bool, verifiedGoodBot bool) RiskResult {
	if e == nil || req == nil {
		return RiskResult{Score: 0, Action: "allow"}
	}
	e.mu.RLock()
	pol := e.policy
	e.mu.RUnlock()
	if !pol.Enabled || verifiedHuman || verifiedGoodBot {
		return RiskResult{Score: 0, Action: "allow"}
	}

	e.scored.Add(1)
	score := 0
	var reasons []string

	ua := req.UserAgent()
	lua := strings.ToLower(ua)

	// 1. Missing or empty User-Agent
	if strings.TrimSpace(ua) == "" {
		score += 40
		reasons = append(reasons, "missing_ua")
	} else {
		// 2. Headless browser automation markers
		for _, tok := range headlessTokens {
			if strings.Contains(lua, tok) {
				score += 65
				reasons = append(reasons, "headless_automation:"+tok)
				break
			}
		}
		// 3. Scripting / scanner HTTP libraries
		for _, tok := range cliBotTokens {
			if strings.Contains(lua, tok) {
				score += 45
				reasons = append(reasons, "script_client:"+tok)
				break
			}
		}
	}

	// 4. Browser header coherence: claims to be Chrome/Firefox/Safari/Edge yet lacks Accept-Language / Accept
	claimsBrowser := strings.Contains(lua, "mozilla/5.0") && (strings.Contains(lua, "chrome/") || strings.Contains(lua, "firefox/") || strings.Contains(lua, "safari/"))
	if claimsBrowser {
		if req.Header.Get("Accept-Language") == "" {
			score += 20
			reasons = append(reasons, "missing_accept_language")
		}
		if req.Header.Get("Accept") == "" {
			score += 15
			reasons = append(reasons, "missing_accept")
		}
		// Modern Chrome >=100 on HTTPS always sends Sec-Fetch-Mode / Sec-Ch-Ua
		if req.TLS != nil && strings.Contains(lua, "chrome/1") && req.Header.Get("Sec-Fetch-Mode") == "" && req.Header.Get("Sec-Ch-Ua") == "" {
			score += 20
			reasons = append(reasons, "spoofed_chrome_no_sec_fetch")
		}
	}

	// 5. Connection header / HTTP/1.0 anomaly on modern browser UA
	if claimsBrowser && req.ProtoMajor == 1 && req.ProtoMinor == 0 {
		score += 15
		reasons = append(reasons, "http10_browser_mismatch")
	}

	// 6. Malicious / missing Accept-Encoding for supposed browser
	if claimsBrowser && req.Header.Get("Accept-Encoding") == "" {
		score += 10
		reasons = append(reasons, "missing_accept_encoding")
	}

	if score > 100 {
		score = 100
	}

	action := "allow"
	if score >= pol.BlockScore {
		action = "block"
		if !pol.ObserveOnly {
			e.blocked.Add(1)
		}
	} else if score >= pol.ChallengeScore {
		action = "challenge"
		if !pol.ObserveOnly {
			e.challenged.Add(1)
		}
	}
	if pol.ObserveOnly && action != "allow" {
		action = "observe"
	}
	return RiskResult{Score: score, Action: action, Reasons: reasons}
}

func atoShardIdx(key string) int {
	var h uint32 = 2166136261
	for i := 0; i < len(key); i++ {
		h ^= uint32(key[i])
		h *= 16777619
	}
	return int(h & atoShardMask)
}

// IsLoginPath reports whether reqPath matches a configured login endpoint.
func (e *RiskEngine) IsLoginPath(reqPath string) bool {
	if e == nil {
		return false
	}
	e.mu.RLock()
	pol := e.policy
	e.mu.RUnlock()
	if !pol.ATOEnabled {
		return false
	}
	lp := strings.ToLower(strings.TrimSuffix(reqPath, "/"))
	for _, p := range pol.LoginPaths {
		target := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(p), "/"))
		if target != "" && (lp == target || strings.HasPrefix(lp, target+"/")) {
			return true
		}
	}
	return false
}

// CheckLoginAttempt detects both Password Spraying (1 IP trying many accounts)
// and Distributed Credential Stuffing (many IPs targeting 1 account).
func (e *RiskEngine) CheckLoginAttempt(ip netip.Addr, account string, now time.Time) ATOResult {
	if e == nil || !ip.IsValid() {
		return ATOResult{}
	}
	e.mu.RLock()
	pol := e.policy
	e.mu.RUnlock()
	if !pol.ATOEnabled {
		return ATOResult{}
	}
	acct := strings.ToLower(strings.TrimSpace(account))
	if acct == "" {
		return ATOResult{}
	}
	if len(acct) > 128 {
		acct = acct[:128]
	}
	ipStr := ip.Unmap().String()
	nowSec := now.Unix()

	// 1. Password Spraying: 1 IP trying >= SprayAccountsPerIP distinct accounts in 5 min
	sprayCnt := e.recordATOPair(true, ipStr, acct, nowSec)
	if sprayCnt >= pol.SprayAccountsPerIP {
		act := "challenge"
		if sprayCnt >= pol.SprayAccountsPerIP*2 {
			act = "block"
		}
		if pol.ObserveOnly {
			act = "observe"
		} else {
			e.atoBlocked.Add(1)
		}
		return ATOResult{
			Triggered: true,
			Kind:      "password_spray",
			Action:    act,
			Reason:    "检测到单 IP 密码喷洒攻击（ATO 撞库防护）",
		}
	}

	// 2. Credential Stuffing: >= StuffIPsPerAccount distinct IPs targeting 1 account in 5 min
	stuffCnt := e.recordATOPair(false, acct, ipStr, nowSec)
	if stuffCnt >= pol.StuffIPsPerAccount {
		act := "challenge"
		if stuffCnt >= pol.StuffIPsPerAccount*2 {
			act = "block"
		}
		if pol.ObserveOnly {
			act = "observe"
		} else {
			e.atoBlocked.Add(1)
		}
		return ATOResult{
			Triggered: true,
			Kind:      "credential_stuffing",
			Action:    act,
			Reason:    "检测到多 IP 分布式撞库攻击（ATO 账号接管防护）",
		}
	}
	return ATOResult{}
}

func (e *RiskEngine) recordATOPair(isIPKey bool, primary, secondary string, nowSec int64) int {
	sh := &e.shards[atoShardIdx(primary)]
	sh.mu.Lock()
	defer sh.mu.Unlock()

	if nowSec-sh.lastGC > 60 {
		for k, w := range sh.byIP {
			if nowSec-w.last > atoWindowSecond {
				delete(sh.byIP, k)
			}
		}
		for k, w := range sh.byAcct {
			if nowSec-w.last > atoWindowSecond {
				delete(sh.byAcct, k)
			}
		}
		sh.lastGC = nowSec
	}

	table := sh.byAcct
	if isIPKey {
		table = sh.byIP
	}
	w, ok := table[primary]
	if !ok || nowSec-w.started > atoWindowSecond {
		if !ok && len(table) >= maxATOWindows {
			return 0
		}
		w = &atoWindow{started: nowSec, last: nowSec, items: make(map[string]struct{}, 8)}
		table[primary] = w
	}
	w.last = nowSec
	if len(w.items) < maxSetPerKey {
		w.items[secondary] = struct{}{}
	}
	return len(w.items)
}

// RiskStats summarizes Bot Risk Scoring & ATO runtime counters.
type RiskStats struct {
	Enabled    bool  `json:"enabled"`
	ATOEnabled bool  `json:"ato_enabled"`
	Scored     int64 `json:"scored"`
	Challenged int64 `json:"challenged"`
	Blocked    int64 `json:"blocked"`
	ATOBlocked int64 `json:"ato_blocked"`
}

// Stats returns point-in-time Bot Risk & ATO counters.
func (e *RiskEngine) Stats() RiskStats {
	if e == nil {
		return RiskStats{}
	}
	e.mu.RLock()
	pol := e.policy
	e.mu.RUnlock()
	return RiskStats{
		Enabled:    pol.Enabled,
		ATOEnabled: pol.ATOEnabled,
		Scored:     e.scored.Load(),
		Challenged: e.challenged.Load(),
		Blocked:    e.blocked.Load(),
		ATOBlocked: e.atoBlocked.Load(),
	}
}
