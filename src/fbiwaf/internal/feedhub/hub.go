package feedhub

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	MaxFeedBytes       = 12 << 20
	MaxMergedIPs       = 500000
	MaxMergedURLs      = 150000
	MaxMergedRuleTerms = 10000
)

// FeedSource configures one authoritative open-source rule or threat-intel feed (Chapter 8).
type FeedSource struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Kind            string `json:"kind"` // ip_set|cidr_set|url_set|suricata_http|crs_secrule|cisa_kev
	URL             string `json:"url"`
	License         string `json:"license"`
	IntervalMin     int    `json:"interval_min"`
	Enabled         bool   `json:"enabled"`
	Status          string `json:"status"` // idle|active|stale|error
	ETag            string `json:"etag,omitempty"`
	LastSyncAt      string `json:"last_sync_at,omitempty"`
	LastError       string `json:"last_error,omitempty"`
	Entries         int    `json:"entries"`
	TranslatedCount int    `json:"translated_count,omitempty"`
	SkippedNonHTTP  int    `json:"skipped_non_http,omitempty"`
}

// Config controls Feed Hub auto-update & merged enforcement behavior.
type Config struct {
	AutoUpdate  bool   `json:"auto_update"`
	MergeAction string `json:"merge_action"` // observe|block (default observe per 8.8.1)
}

// MergedSignature is a deduplicated HTTP signature merged from CRS or translated ET Open rules.
type MergedSignature struct {
	ID      string
	FeedID  string
	Msg     string
	Needle  string   // primary lowercase literal fast-match
	Needles []string // all required lowercase literal terms (AND); falls back to Needle when empty
	Target  string   // uri|body|any
}

// Summary reports Feed Hub operational status and merged counts for the Console.
type Summary struct {
	Config            Config       `json:"config"`
	Sources           []FeedSource `json:"sources"`
	MergedIPs         int          `json:"merged_ips"`
	MergedCIDRs       int          `json:"merged_cidrs"`
	MergedURLHosts    int          `json:"merged_url_hosts"`
	MergedSignatures  int          `json:"merged_signatures"`
	KEVCount          int          `json:"kev_count"`
	StaleSources      int          `json:"stale_sources"`
	TotalMatches      int64        `json:"total_matches"`
	LastMergeAt       string       `json:"last_merge_at,omitempty"`
}

// DefaultAuthoritativeFeeds returns 20 global authoritative free open-source rule & threat-intel feeds (8.1 / 8.15).
func DefaultAuthoritativeFeeds() []FeedSource {
	return []FeedSource{
		// --- OWASP CRS v4 Core Web Attack Rules ---
		{
			ID:          "owasp-crs-sqli",
			Name:        "OWASP CRS v4 (SQL 注入核心规则)",
			Kind:        "crs_secrule",
			URL:         "https://raw.githubusercontent.com/coreruleset/coreruleset/main/rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf",
			License:     "Apache-2.0",
			IntervalMin: 1440,
			Enabled:     true,
			Status:      "idle",
		},
		{
			ID:          "owasp-crs-xss",
			Name:        "OWASP CRS v4 (XSS 跨站脚本规则)",
			Kind:        "crs_secrule",
			URL:         "https://raw.githubusercontent.com/coreruleset/coreruleset/main/rules/REQUEST-941-APPLICATION-ATTACK-XSS.conf",
			License:     "Apache-2.0",
			IntervalMin: 1440,
			Enabled:     true,
			Status:      "idle",
		},
		{
			ID:          "owasp-crs-rce",
			Name:        "OWASP CRS v4 (远程命令执行 RCE 规则)",
			Kind:        "crs_secrule",
			URL:         "https://raw.githubusercontent.com/coreruleset/coreruleset/main/rules/REQUEST-932-APPLICATION-ATTACK-RCE.conf",
			License:     "Apache-2.0",
			IntervalMin: 1440,
			Enabled:     true,
			Status:      "idle",
		},
		{
			ID:          "owasp-crs-lfi",
			Name:        "OWASP CRS v4 (本地文件包含 LFI 规则)",
			Kind:        "crs_secrule",
			URL:         "https://raw.githubusercontent.com/coreruleset/coreruleset/main/rules/REQUEST-930-APPLICATION-ATTACK-LFI.conf",
			License:     "Apache-2.0",
			IntervalMin: 1440,
			Enabled:     true,
			Status:      "idle",
		},
		{
			ID:          "owasp-crs-php",
			Name:        "OWASP CRS v4 (PHP 注入攻击规则)",
			Kind:        "crs_secrule",
			URL:         "https://raw.githubusercontent.com/coreruleset/coreruleset/main/rules/REQUEST-933-APPLICATION-ATTACK-PHP.conf",
			License:     "Apache-2.0",
			IntervalMin: 1440,
			Enabled:     true,
			Status:      "idle",
		},
		// --- Emerging Threats Open (Suricata IDS -> WAF Auto Translation) ---
		{
			ID:          "et-open-http",
			Name:        "Emerging Threats Open (Web 应用漏洞利用规则)",
			Kind:        "suricata_http",
			URL:         "https://rules.emergingthreats.net/open/suricata-6.0/rules/emerging-web_specific_apps.rules",
			License:     "ET Open / BSD (运行时订阅)",
			IntervalMin: 1440,
			Enabled:     true,
			Status:      "idle",
		},
		{
			ID:          "et-open-webserver",
			Name:        "Emerging Threats Open (Web 服务器攻击规则)",
			Kind:        "suricata_http",
			URL:         "https://rules.emergingthreats.net/open/suricata-6.0/rules/emerging-web_server.rules",
			License:     "ET Open / BSD (运行时订阅)",
			IntervalMin: 1440,
			Enabled:     true,
			Status:      "idle",
		},
		{
			ID:          "et-open-scanners",
			Name:        "Emerging Threats Open (自动化扫描器特征规则)",
			Kind:        "suricata_http",
			URL:         "https://rules.emergingthreats.net/open/suricata-6.0/rules/emerging-scan.rules",
			License:     "ET Open / BSD (运行时订阅)",
			IntervalMin: 1440,
			Enabled:     true,
			Status:      "idle",
		},
		// --- Global Malicious IP Reputation Feeds ---
		{
			ID:          "ipsum-malicious-ips",
			Name:        "IPsum Level 3+ (30+ 全球威胁源交叉确认恶意 IP)",
			Kind:        "ip_set",
			URL:         "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt",
			License:     "Public Domain (Unlicense)",
			IntervalMin: 180,
			Enabled:     true,
			Status:      "idle",
		},
		{
			ID:          "abusech-feodo",
			Name:        "abuse.ch Feodo Tracker (僵尸网络 C2 恶意 IP)",
			Kind:        "ip_set",
			URL:         "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
			License:     "CC0 (abuse.ch)",
			IntervalMin: 60,
			Enabled:     true,
			Status:      "idle",
		},
		{
			ID:          "cins-army",
			Name:        "CINS Army (全球蜜罐实时捕获攻击 IP)",
			Kind:        "ip_set",
			URL:         "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/ciarmy.ipset",
			License:     "Free Public (CINS / FireHOL)",
			IntervalMin: 120,
			Enabled:     true,
			Status:      "idle",
		},
		{
			ID:          "blocklist-de-all",
			Name:        "Blocklist.de All (全球 Fail2Ban 暴力破解与攻击 IP)",
			Kind:        "ip_set",
			URL:         "https://lists.blocklist.de/lists/all.txt",
			License:     "Free Public (Blocklist.de)",
			IntervalMin: 120,
			Enabled:     true,
			Status:      "idle",
		},
		{
			ID:          "greensnow-blocklist",
			Name:        "GreenSnow (全球高危扫描与暴力攻击 IP)",
			Kind:        "ip_set",
			URL:         "https://blocklist.greensnow.co/greensnow.txt",
			License:     "Free Public (GreenSnow)",
			IntervalMin: 180,
			Enabled:     true,
			Status:      "idle",
		},
		{
			ID:          "et-compromised-ips",
			Name:        "Emerging Threats Compromised IPs (已失陷肉鸡 IP)",
			Kind:        "ip_set",
			URL:         "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
			License:     "ET Open / BSD",
			IntervalMin: 180,
			Enabled:     true,
			Status:      "idle",
		},
		{
			ID:          "binarydefense-banlist",
			Name:        "Binary Defense Artillery (开源蜜罐威胁情报 IP)",
			Kind:        "ip_set",
			URL:         "https://www.binarydefense.com/banlist.txt",
			License:     "Free Public (Binary Defense)",
			IntervalMin: 180,
			Enabled:     true,
			Status:      "idle",
		},
		{
			ID:          "tor-exit-nodes",
			Name:        "Tor Project 出口节点列表 (匿名代理出口 IP)",
			Kind:        "ip_set",
			URL:         "https://check.torproject.org/torbulkexitlist",
			License:     "Public (Tor Project)",
			IntervalMin: 360,
			Enabled:     true,
			Status:      "idle",
		},
		// --- Global Malicious CIDR Netsets ---
		{
			ID:          "spamhaus-drop",
			Name:        "Spamhaus DROP (高危恶意网段 CIDR)",
			Kind:        "cidr_set",
			URL:         "https://www.spamhaus.org/drop/drop.txt",
			License:     "Spamhaus Free Public",
			IntervalMin: 180,
			Enabled:     true,
			Status:      "idle",
		},
		{
			ID:          "firehol-level1",
			Name:        "FireHOL Level 1 (顶级高置信全球恶意网段聚合)",
			Kind:        "cidr_set",
			URL:         "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
			License:     "GPL-2.0 (FireHOL)",
			IntervalMin: 180,
			Enabled:     true,
			Status:      "idle",
		},
		// --- Global Phishing / Malicious URL Feeds ---
		{
			ID:          "openphish-feed",
			Name:        "OpenPhish Community (全球实时钓鱼域名情报)",
			Kind:        "url_set",
			URL:         "https://openphish.com/feed.txt",
			License:     "Free Community (OpenPhish)",
			IntervalMin: 180,
			Enabled:     true,
			Status:      "idle",
		},
		// --- Known Exploited Vulnerabilities ---
		{
			ID:          "cisa-kev",
			Name:        "CISA KEV (全球已知在野利用漏洞清单)",
			Kind:        "cisa_kev",
			URL:         "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
			License:     "Public Domain (US CISA)",
			IntervalMin: 360,
			Enabled:     true,
			Status:      "idle",
		},
	}
}

// Hub manages automatic fetching, translation, deduplication, and merging of open-source feeds.
type Hub struct {
	mu           sync.RWMutex
	dir          string
	httpClient   *http.Client
	cfg          Config
	sources      map[string]*FeedSource
	// Merged runtime lookup tables (swapped atomically under lock)
	ips          map[netip.Addr]string
	cidrs        []cidrItem
	hosts        map[string]string
	sigs         []MergedSignature
	kevCount     int
	lastMergeAt  time.Time
	totalMatches atomic.Int64
	stopCh       chan struct{}
	stopOnce     sync.Once
}

type cidrItem struct {
	prefix netip.Prefix
	feedID string
}

// NewHub initializes a Feed Hub with the 6 default authoritative feeds and loads cached snapshots.
func NewHub(dataDir string, client *http.Client) *Hub {
	if dataDir == "" {
		dataDir = "data"
	}
	if client == nil {
		client = &http.Client{Timeout: 25 * time.Second}
	}
	h := &Hub{
		dir:        filepath.Join(dataDir, "feedhub"),
		httpClient: client,
		cfg:        Config{AutoUpdate: true, MergeAction: "observe"},
		sources:    make(map[string]*FeedSource),
		ips:        make(map[netip.Addr]string),
		hosts:      make(map[string]string),
		stopCh:     make(chan struct{}),
	}
	for _, s := range DefaultAuthoritativeFeeds() {
		cp := s
		h.sources[cp.ID] = &cp
	}
	h.loadStateAndSnapshots()
	return h
}

// Start launches the background auto-update & auto-merge scheduler.
func (h *Hub) Start() {
	go func() {
		// Brief delay after boot so gateway startup stays instant.
		select {
		case <-h.stopCh:
			return
		case <-time.After(15 * time.Second):
		}
		if h.Config().AutoUpdate {
			h.SyncAll(context.Background())
		}
		ticker := time.NewTicker(30 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-h.stopCh:
				return
			case <-ticker.C:
				if h.Config().AutoUpdate {
					h.SyncDue(context.Background())
				}
			}
		}
	}()
}

// Close stops background syncing.
func (h *Hub) Close() {
	if h == nil {
		return
	}
	h.stopOnce.Do(func() { close(h.stopCh) })
}

// Config returns current Feed Hub settings.
func (h *Hub) Config() Config {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.cfg
}

// UpdateConfig updates auto_update, merge_action, and optional per-source enabled flags.
func (h *Hub) UpdateConfig(cfg Config, enabledMap map[string]bool) {
	if cfg.MergeAction != "block" {
		cfg.MergeAction = "observe"
	}
	h.mu.Lock()
	h.cfg = cfg
	for id, en := range enabledMap {
		if s, ok := h.sources[id]; ok {
			s.Enabled = en
		}
	}
	h.mu.Unlock()
	h.rebuildMergedTables()
	h.saveState()
}

// AddOrReplaceSources allows tests or operators to configure custom feeds.
func (h *Hub) SetSources(list []FeedSource) {
	h.mu.Lock()
	h.sources = make(map[string]*FeedSource, len(list))
	for _, s := range list {
		cp := s
		h.sources[cp.ID] = &cp
	}
	h.mu.Unlock()
}

// Summary returns full Feed Hub status for the management API & Console.
func (h *Hub) Summary() Summary {
	h.mu.RLock()
	srcs := make([]FeedSource, 0, len(h.sources))
	stale := 0
	for _, s := range h.sources {
		srcs = append(srcs, *s)
		if s.Status == "stale" || s.Status == "error" {
			stale++
		}
	}
	sort.Slice(srcs, func(i, j int) bool { return srcs[i].ID < srcs[j].ID })
	out := Summary{
		Config:           h.cfg,
		Sources:          srcs,
		MergedIPs:        len(h.ips),
		MergedCIDRs:      len(h.cidrs),
		MergedURLHosts:   len(h.hosts),
		MergedSignatures: len(h.sigs),
		KEVCount:         h.kevCount,
		StaleSources:     stale,
		TotalMatches:     h.totalMatches.Load(),
	}
	if !h.lastMergeAt.IsZero() {
		out.LastMergeAt = h.lastMergeAt.UTC().Format(time.RFC3339)
	}
	h.mu.RUnlock()
	return out
}

// SyncDue fetches feeds whose interval has elapsed and re-merges.
func (h *Hub) SyncDue(ctx context.Context) int {
	h.mu.RLock()
	var due []string
	now := time.Now().UTC()
	for id, s := range h.sources {
		if !s.Enabled {
			continue
		}
		if s.LastSyncAt == "" {
			due = append(due, id)
			continue
		}
		if t, err := time.Parse(time.RFC3339, s.LastSyncAt); err != nil || now.Sub(t) >= time.Duration(maxInt(s.IntervalMin, 15))*time.Minute {
			due = append(due, id)
		}
	}
	h.mu.RUnlock()
	return h.syncIDs(ctx, due)
}

// SyncAll immediately fetches all enabled feeds and atomically merges them.
func (h *Hub) SyncAll(ctx context.Context) int {
	h.mu.RLock()
	var ids []string
	for id, s := range h.sources {
		if s.Enabled {
			ids = append(ids, id)
		}
	}
	h.mu.RUnlock()
	return h.syncIDs(ctx, ids)
}

func (h *Hub) syncIDs(ctx context.Context, ids []string) int {
	if len(ids) == 0 {
		return 0
	}
	_ = os.MkdirAll(filepath.Join(h.dir, "snapshots"), 0o750)
	const workers = 5
	jobs := make(chan string, len(ids))
	for _, id := range ids {
		jobs <- id
	}
	close(jobs)
	var okCount atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < workers && i < len(ids); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range jobs {
				if h.syncOne(ctx, id) {
					okCount.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	h.rebuildMergedTables()
	h.saveState()
	return int(okCount.Load())
}

func (h *Hub) syncOne(ctx context.Context, id string) bool {
	h.mu.RLock()
	src, ok := h.sources[id]
	if !ok {
		h.mu.RUnlock()
		return false
	}
	urlStr, etag := src.URL, src.ETag
	h.mu.RUnlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, urlStr, nil)
	if err != nil {
		h.markError(id, err.Error())
		return false
	}
	req.Header.Set("User-Agent", "FBI-WAF-FeedHub/1.0")
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	resp, err := h.httpClient.Do(req)
	if err != nil {
		h.markError(id, err.Error())
		return false
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		h.mu.Lock()
		if s, ok := h.sources[id]; ok {
			s.Status = "active"
			s.LastSyncAt = time.Now().UTC().Format(time.RFC3339)
			s.LastError = ""
		}
		h.mu.Unlock()
		return true
	}
	if resp.StatusCode >= 300 {
		h.markError(id, fmt.Sprintf("HTTP %d", resp.StatusCode))
		return false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxFeedBytes))
	if err != nil {
		h.markError(id, err.Error())
		return false
	}
	snapPath := filepath.Join(h.dir, "snapshots", id+".dat")
	if err := os.WriteFile(snapPath, body, 0o640); err != nil {
		h.markError(id, err.Error())
		return false
	}

	h.mu.Lock()
	if s, ok := h.sources[id]; ok {
		s.Status = "active"
		s.ETag = resp.Header.Get("ETag")
		s.LastSyncAt = time.Now().UTC().Format(time.RFC3339)
		s.LastError = ""
	}
	h.mu.Unlock()
	return true
}

func (h *Hub) markError(id, errMsg string) {
	h.mu.Lock()
	if s, ok := h.sources[id]; ok {
		if s.Entries > 0 {
			s.Status = "stale" // Keep last valid snapshot, mark STALE (8.8.11)
		} else {
			s.Status = "error"
		}
		s.LastError = errMsg
	}
	h.mu.Unlock()
	log.Printf("[feedhub] 同步 %s 失败（保留旧快照）: %s", id, errMsg)
}

var reservedNonPublicNets = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"), // RFC 6598 CGNAT (carrier-grade NAT)
}

func isNonPublicAddr(a netip.Addr) bool {
	u := a.Unmap()
	if !u.IsValid() || u.IsLoopback() || u.IsPrivate() || u.IsLinkLocalUnicast() || u.IsLinkLocalMulticast() || u.IsUnspecified() || u.IsMulticast() {
		return true
	}
	for _, p := range reservedNonPublicNets {
		if p.Contains(u) {
			return true
		}
	}
	return false
}

func isNonPublicPrefix(p netip.Prefix) bool {
	if !p.IsValid() || p.Bits() == 0 {
		return true
	}
	addr := p.Masked().Addr().Unmap()
	if isNonPublicAddr(addr) {
		return true
	}
	// Reject any overly broad prefix that overlaps loopback, RFC1918, or CGNAT space.
	for _, probe := range []netip.Addr{
		netip.MustParseAddr("127.0.0.1"),
		netip.MustParseAddr("10.0.0.1"),
		netip.MustParseAddr("100.64.0.1"),
		netip.MustParseAddr("172.16.0.1"),
		netip.MustParseAddr("192.168.1.1"),
		netip.MustParseAddr("::1"),
	} {
		if p.Contains(probe) {
			return true
		}
	}
	return false
}

func sigMatchesURI(sig MergedSignature, ul string) bool {
	if len(sig.Needles) > 0 {
		for _, n := range sig.Needles {
			if !strings.Contains(ul, n) {
				return false
			}
		}
		return true
	}
	return sig.Needle != "" && strings.Contains(ul, sig.Needle)
}

func sigDedupKey(sig MergedSignature) string {
	if len(sig.Needles) > 0 {
		return strings.Join(sig.Needles, "\x00")
	}
	return sig.Needle
}

// MatchIPThreat checks only source IP / CIDR reputation against merged open-source IP threat feeds.
// Returns (matched, action "observe"|"block", feedID, reason).
func (h *Hub) MatchIPThreat(ip netip.Addr) (bool, string, string, string) {
	if h == nil || !ip.IsValid() || isNonPublicAddr(ip) {
		return false, "", "", ""
	}
	h.mu.RLock()
	action := h.cfg.MergeAction
	if action != "block" {
		action = "observe"
	}
	u := ip.Unmap()
	if fid, ok := h.ips[u]; ok {
		h.mu.RUnlock()
		h.totalMatches.Add(1)
		return true, action, fid, "命中权威恶意 IP 情报 (" + fid + ")"
	}
	for _, c := range h.cidrs {
		if c.prefix.Contains(u) {
			h.mu.RUnlock()
			h.totalMatches.Add(1)
			return true, action, c.feedID, "命中权威恶意网段情报 (" + c.feedID + ")"
		}
	}
	h.mu.RUnlock()
	return false, "", "", ""
}

// MatchThreat checks a request against all merged open-source threat-intel & translated rules.
// Returns (matched, action "observe"|"block", feedID, reason).
func (h *Hub) MatchThreat(ip netip.Addr, host, uri string) (bool, string, string, string) {
	if h == nil {
		return false, "", "", ""
	}
	if matched, action, fid, reason := h.MatchIPThreat(ip); matched {
		return true, action, fid, reason
	}
	h.mu.RLock()
	action := h.cfg.MergeAction
	if action != "block" {
		action = "observe"
	}
	if host != "" {
		hl := strings.ToLower(host)
		if i := strings.LastIndexByte(hl, ':'); i > 0 {
			hl = hl[:i]
		}
		if fid, ok := h.hosts[hl]; ok {
			h.mu.RUnlock()
			h.totalMatches.Add(1)
			return true, action, fid, "命中权威恶意域名/URL 情报 (" + fid + ")"
		}
	}
	if uri != "" && len(h.sigs) > 0 {
		ul := strings.ToLower(uri)
		for _, sig := range h.sigs {
			if sigMatchesURI(sig, ul) {
				h.mu.RUnlock()
				h.totalMatches.Add(1)
				return true, action, sig.FeedID, fmt.Sprintf("命中合并开源规则 [%s] %s", sig.ID, sig.Msg)
			}
		}
	}
	h.mu.RUnlock()
	return false, "", "", ""
}

// rebuildMergedTables parses all enabled cached snapshots, translates Suricata/CRS rules, and merges deduplicated tables.
func (h *Hub) rebuildMergedTables() {
	h.mu.RLock()
	srcs := make([]FeedSource, 0, len(h.sources))
	for _, s := range h.sources {
		srcs = append(srcs, *s)
	}
	h.mu.RUnlock()

	newIPs := make(map[netip.Addr]string)
	var newCIDRs []cidrItem
	seenCIDR := make(map[string]bool)
	newHosts := make(map[string]string)
	var newSigs []MergedSignature
	seenSig := make(map[string]bool)
	kevTotal := 0

	counts := make(map[string]int)
	transCounts := make(map[string]int)
	skipCounts := make(map[string]int)

	for _, s := range srcs {
		if !s.Enabled {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(h.dir, "snapshots", s.ID+".dat"))
		if err != nil || len(raw) == 0 {
			continue
		}
		switch s.Kind {
		case "ip_set":
			n := 0
			sc := bufio.NewScanner(strings.NewReader(string(raw)))
			for sc.Scan() {
				line := strings.TrimSpace(sc.Text())
				if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
					continue
				}
				if a, err := netip.ParseAddr(line); err == nil && !isNonPublicAddr(a) {
					if len(newIPs) < MaxMergedIPs {
						newIPs[a.Unmap()] = s.ID
					}
					n++
				}
			}
			counts[s.ID] = n

		case "cidr_set":
			n := 0
			sc := bufio.NewScanner(strings.NewReader(string(raw)))
			for sc.Scan() {
				line := strings.TrimSpace(sc.Text())
				if line == "" || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "#") {
					continue
				}
				if semi := strings.IndexByte(line, ';'); semi >= 0 {
					line = strings.TrimSpace(line[:semi])
				}
				if p, err := netip.ParsePrefix(line); err == nil && !isNonPublicPrefix(p) {
					k := p.String()
					if !seenCIDR[k] && len(newCIDRs) < MaxMergedIPs {
						seenCIDR[k] = true
						newCIDRs = append(newCIDRs, cidrItem{prefix: p, feedID: s.ID})
					}
					n++
				} else if ip, err := netip.ParseAddr(line); err == nil && !isNonPublicAddr(ip) {
					ip = ip.Unmap()
					if _, exists := newIPs[ip]; !exists && len(newIPs) < MaxMergedIPs {
						newIPs[ip] = s.ID
					}
					n++
				}
			}
			counts[s.ID] = n

		case "url_set":
			n := 0
			sc := bufio.NewScanner(strings.NewReader(string(raw)))
			for sc.Scan() {
				line := strings.TrimSpace(sc.Text())
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				if u, err := url.Parse(line); err == nil && u.Hostname() != "" {
					host := strings.ToLower(u.Hostname())
					if len(newHosts) < MaxMergedURLs {
						newHosts[host] = s.ID
					}
					n++
				}
			}
			counts[s.ID] = n

		case "cisa_kev":
			var doc struct {
				Vulnerabilities []struct {
					CVEID string `json:"cveID"`
				} `json:"vulnerabilities"`
			}
			if json.Unmarshal(raw, &doc) == nil {
				kevTotal = len(doc.Vulnerabilities)
				counts[s.ID] = kevTotal
			}

		case "suricata_http":
			sigs, trans, skipped := translateSuricataHTTP(s.ID, string(raw))
			counts[s.ID] = trans
			transCounts[s.ID] = trans
			skipCounts[s.ID] = skipped
			for _, sg := range sigs {
				k := sigDedupKey(sg)
				if !seenSig[k] && len(newSigs) < MaxMergedRuleTerms {
					seenSig[k] = true
					newSigs = append(newSigs, sg)
				}
			}

		case "crs_secrule":
			sigs, secRules := parseCRSSecRules(s.ID, string(raw))
			counts[s.ID] = secRules
			for _, sg := range sigs {
				k := sigDedupKey(sg)
				if !seenSig[k] && len(newSigs) < MaxMergedRuleTerms {
					seenSig[k] = true
					newSigs = append(newSigs, sg)
				}
			}
		}
	}

	h.mu.Lock()
	h.ips = newIPs
	h.cidrs = newCIDRs
	h.hosts = newHosts
	h.sigs = newSigs
	h.kevCount = kevTotal
	h.lastMergeAt = time.Now().UTC()
	for id, n := range counts {
		if s, ok := h.sources[id]; ok {
			s.Entries = n
			s.TranslatedCount = transCounts[id]
			s.SkippedNonHTTP = skipCounts[id]
		}
	}
	h.mu.Unlock()
}

var (
	suriMsgRe     = regexp.MustCompile(`msg:"([^"]+)"`)
	suriSidRe     = regexp.MustCompile(`sid:([0-9]+)`)
	suriContentRe = regexp.MustCompile(`content:"([^"]+)"`)
	crsIDRe       = regexp.MustCompile(`id:([0-9]+)`)
	crsMsgRe      = regexp.MustCompile(`msg:'([^']+)'`)
	crsPmRe       = regexp.MustCompile(`@pm\s+([^"]+)`)

	suriSkipKeywords = []string{
		"flowbits:", "byte_test:", "byte_jump:", "pcre:",
		"to_client", "from_server", "content:!",
		"http.request_body", "http_client_body",
		"http.response_body", "file.data", "file_data",
		"http.header", "http_header",
		"http.cookie", "http_cookie",
		"http.user_agent", "http_user_agent",
		"http.host", "http_host",
		"http.stat_code", "http_stat_code", "http.stat_msg",
		"http.referer", "http.accept",
		"http.content_type", "http.content_len",
	}
	suriHTTPMethods = map[string]bool{
		"get": true, "post": true, "put": true, "head": true,
		"delete": true, "patch": true, "options": true,
	}
)

// translateSuricataHTTP translates URI-only HTTP Suricata IDS rules into high-precision WAF literal signatures (8.5).
// Rules that depend on PCRE, response buffers, headers/body/UA, negated content, or hex escapes are skipped so
// partial prefix extraction (e.g. "/api/v" or "/api/v1/") can never trigger false positives.
func translateSuricataHTTP(feedID, raw string) ([]MergedSignature, int, int) {
	var out []MergedSignature
	translated, skipped := 0, 0
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !strings.HasPrefix(line, "alert http") && !strings.Contains(line, "http_uri") {
			skipped++
			continue
		}
		low := strings.ToLower(line)
		if !strings.Contains(low, "http_uri") && !strings.Contains(low, "http.uri") && !strings.Contains(low, "http_raw_uri") {
			skipped++
			continue
		}
		unsupported := false
		for _, kw := range suriSkipKeywords {
			if strings.Contains(low, kw) {
				unsupported = true
				break
			}
		}
		if unsupported {
			skipped++
			continue
		}
		matches := suriContentRe.FindAllStringSubmatch(line, -1)
		if len(matches) == 0 {
			skipped++
			continue
		}
		hasMethod := strings.Contains(low, "http.method") || strings.Contains(low, "http_method")
		needles := make([]string, 0, len(matches))
		seenTerm := make(map[string]bool, len(matches))
		longest := ""
		hasHex := false
		for idx, m := range matches {
			term := strings.ToLower(strings.TrimSpace(m[1]))
			if strings.Contains(term, "|") {
				hasHex = true
				break
			}
			if term == "" {
				continue
			}
			if hasMethod && idx == 0 && suriHTTPMethods[term] {
				continue
			}
			if !seenTerm[term] {
				seenTerm[term] = true
				needles = append(needles, term)
				if len(term) > len(longest) {
					longest = term
				}
			}
		}
		if hasHex || len(needles) == 0 {
			skipped++
			continue
		}
		if len(needles) == 1 && len(needles[0]) < 8 {
			skipped++
			continue
		}
		if len(needles) >= 2 && len(longest) < 6 {
			skipped++
			continue
		}
		msg := "ET Open HTTP Signature"
		if mm := suriMsgRe.FindStringSubmatch(line); len(mm) >= 2 {
			msg = mm[1]
		}
		sid := "et"
		if sm := suriSidRe.FindStringSubmatch(line); len(sm) >= 2 {
			sid = "et-" + sm[1]
		}
		out = append(out, MergedSignature{
			ID:      sid,
			FeedID:  feedID,
			Msg:     msg,
			Needle:  longest,
			Needles: needles,
			Target:  "uri",
		})
		translated++
	}
	return out, translated, skipped
}

// parseCRSSecRules extracts @pm phrase-match signatures and SecRule count from OWASP CRS .conf files.
func parseCRSSecRules(feedID, raw string) ([]MergedSignature, int) {
	var out []MergedSignature
	secRules := 0
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "SecRule ") {
			secRules++
		}
		if !strings.Contains(line, "@pm ") {
			continue
		}
		pm := crsPmRe.FindStringSubmatch(line)
		if len(pm) < 2 {
			continue
		}
		id := "crs"
		if im := crsIDRe.FindStringSubmatch(line); len(im) >= 2 {
			id = "crs-" + im[1]
		}
		msg := "OWASP CRS Signature"
		if mm := crsMsgRe.FindStringSubmatch(line); len(mm) >= 2 {
			msg = mm[1]
		}
		for _, term := range strings.Fields(pm[1]) {
			t := strings.ToLower(strings.TrimSpace(term))
			if len(t) >= 6 {
				out = append(out, MergedSignature{ID: id, FeedID: feedID, Msg: msg, Needle: t, Target: "uri"})
			}
		}
	}
	if secRules < len(out) {
		secRules = len(out)
	}
	return out, secRules
}

func (h *Hub) stateFile() string {
	return filepath.Join(h.dir, "state.json")
}

func (h *Hub) loadStateAndSnapshots() {
	if raw, err := os.ReadFile(h.stateFile()); err == nil {
		var saved struct {
			Config  Config       `json:"config"`
			Sources []FeedSource `json:"sources"`
		}
		if json.Unmarshal(raw, &saved) == nil {
			h.cfg = saved.Config
			for _, s := range saved.Sources {
				if cur, ok := h.sources[s.ID]; ok {
					cur.Enabled = s.Enabled
					cur.ETag = s.ETag
					cur.LastSyncAt = s.LastSyncAt
					cur.Status = s.Status
					cur.LastError = s.LastError
				}
			}
		}
	}
	h.rebuildMergedTables()
}

func (h *Hub) saveState() {
	sum := h.Summary()
	doc := struct {
		Config  Config       `json:"config"`
		Sources []FeedSource `json:"sources"`
	}{Config: sum.Config, Sources: sum.Sources}
	if raw, err := json.MarshalIndent(doc, "", "  "); err == nil {
		_ = os.MkdirAll(h.dir, 0o750)
		_ = os.WriteFile(h.stateFile(), raw, 0o640)
	}
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
