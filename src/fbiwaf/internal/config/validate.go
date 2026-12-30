package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"fbiwaf/internal/responsepage"
)

// Problems collects every configuration error so the operator sees the whole
// list at once instead of fixing one typo per restart.
type Problems struct {
	list []string
}

// Add records one problem.
func (p *Problems) Add(format string, args ...any) {
	p.list = append(p.list, fmt.Sprintf(format, args...))
}

// Len reports how many problems were collected.
func (p *Problems) Len() int { return len(p.list) }

// Err returns a joined error, or nil when nothing was collected.
func (p *Problems) Err() error {
	if len(p.list) == 0 {
		return nil
	}
	return errors.New(strings.Join(p.list, "；"))
}

// Validate checks structural invariants of the whole configuration. It runs
// before normalize() so that a negative or zero value is reported instead of
// being silently rewritten into a default.
func Validate(c *Config) error {
	if c == nil {
		return errors.New("配置为空")
	}
	var p Problems
	if err := ValidateIdentity(c); err != nil {
		p.Add("identity: %v", err)
	}
	if err := responsepage.Validate(c.ResponsePages); err != nil {
		p.Add("response_pages: %v", err)
	}
	if err := ValidatePolicyState(c); err != nil {
		p.Add("policy_state_dir: %v", err)
	}
	if err := ValidateEvidence(c); err != nil {
		p.Add("evidence: %v", err)
	}
	if err := ValidateSemanticModels(c.SemanticModels); err != nil {
		p.Add("%v", err)
	}
	if err := ValidatePolicySync(c.PolicySync, c.Sites); err != nil {
		p.Add("policy_sync: %v", err)
	}
	if err := ValidateCluster(c.Cluster); err != nil {
		p.Add("cluster: %v", err)
	}
	if len(c.FeedbackDir) > 4096 || hasControl(c.FeedbackDir) {
		p.Add("feedback_dir: 路径过长或含控制字符")
	}

	if len(c.Sites) == 0 {
		p.Add("sites: 至少需要配置一个受保护站点")
	}

	seenID := map[string]bool{}
	seenDomain := map[string]string{}
	for i := range c.Sites {
		s := &c.Sites[i]
		at := fmt.Sprintf("sites[%d]", i)
		if strings.TrimSpace(s.Name) == "" {
			p.Add("%s.name: 不能为空", at)
		}
		if hasControl(s.Name) {
			p.Add("%s.name: 含控制字符（会污染日志）", at)
		}
		if hasControl(s.Upstream) {
			p.Add("%s.upstream: 含控制字符", at)
		}
		id := s.ID
		if id == "" {
			id = s.Name
		}
		if id != "" {
			if seenID[id] {
				p.Add("%s.id: 站点 id %q 重复", at, id)
			}
			seenID[id] = true
		}
		if err := ValidateSiteUpstreams(s); err != nil {
			p.Add("%s: %v", at, err)
		}
		switch s.Mode {
		case "", ModeOff, ModeMonitor, ModeBlock:
		default:
			p.Add("%s.mode: 未知模式 %q（可选 off/monitor/block）", at, string(s.Mode))
		}
		for _, d := range s.Domains {
			d = strings.ToLower(strings.TrimSpace(d))
			if d == "" || hasControl(d) || strings.ContainsAny(d, " /\\") {
				p.Add("%s.domains: 非法域名 %q", at, d)
				continue
			}
			if owner, dup := seenDomain[d]; dup && owner != id {
				p.Add("%s.domains: 域名 %q 已被站点 %q 占用", at, d, owner)
			}
			seenDomain[d] = id
		}
		validateCC(&p, at+".cc", s.CC)
		if err := ValidateTamperGlobs(s.TamperGlob); err != nil {
			p.Add("%s.%v", at, err)
		}
		if err := ValidateHotlink(s.Hotlink); err != nil {
			p.Add("%s.%v", at, err)
		}
		if s.ResponsePages != nil {
			if err := responsepage.Validate(*s.ResponsePages); err != nil {
				p.Add("%s.response_pages: %v", at, err)
			}
		}
		if s.Fusion != nil {
			if err := s.Fusion.Validate(); err != nil {
				p.Add("%s.fusion: %v", at, err)
			}
		}
		if err := ValidateWaitingRoom(s.WaitingRoom); err != nil {
			p.Add("%s.%v", at, err)
		}
		if err := ValidateRateLimit(s.RateLimit); err != nil {
			p.Add("%s.%v", at, err)
		}
		if err := ValidateReplayProtection(s.ReplayProtection); err != nil {
			p.Add("%s.%v", at, err)
		}
		if err := ValidateCustomRules(s.CustomRules); err != nil {
			p.Add("%s.%v", at, err)
		}
		if err := ValidateSiteAuth(s.SiteAuth); err != nil {
			p.Add("%s.%v", at, err)
		}
		if err := ValidateMaintenance(s.Maintenance); err != nil {
			p.Add("%s.%v", at, err)
		}
		switch s.RunMode {
		case "", "reverse_proxy", "mirror", "cloud_gateway":
		default:
			p.Add("%s.run_mode: 可选 reverse_proxy/mirror/cloud_gateway", at)
		}
	}

	validateCC(&p, "cc", c.CC)
	if err := ValidateRateLimit(c.RateLimit); err != nil {
		p.Add("%v", err)
	}
	if err := ValidateCustomRules(c.CustomRules); err != nil {
		p.Add("%v", err)
	}
	if err := ValidateIPGroups(c.IPGroups); err != nil {
		p.Add("%v", err)
	}
	if err := ValidateACLPolicy(c.ACLPolicy); err != nil {
		p.Add("%v", err)
	}
	if err := ValidateSyslog(c.Syslog); err != nil {
		p.Add("%v", err)
	}
	if err := ValidateDataRetention(c.DataRetention); err != nil {
		p.Add("%v", err)
	}
	validateRules(&p, c.Rules)
	validateServer(&p, c.Server)
	validateAdmin(&p, c.Admin)
	if err := ValidateWebhook(c.Webhook); err != nil {
		p.Add("webhook: %v", err)
	}
	if c.Admin.APIToken != "" && (len(c.Admin.APIToken) < 32 || len(c.Admin.APIToken) > 512 || strings.ContainsAny(c.Admin.APIToken, " \t\r\n")) {
		p.Add("admin.api_token: 必须是 32–512 字符且不含空白的独立令牌")
	}
	validateListeners(&p, c)
	validateSubscribe(&p, c.Subscribe)

	return p.Err()
}

// validateSubscribe rejects a channel definition the updater cannot honour:
// a URL scheme other than http/https/file, a key that is not a 32-byte Ed25519
// public key, and intervals that would hammer a source.
func validateSubscribe(p *Problems, s Subscribe) {
	switch s.Channel {
	case "", "stable", "beta":
	default:
		p.Add("subscribe.channel: 未知通道 %q（可选 stable/beta）", s.Channel)
	}
	if strings.TrimSpace(s.Dir) == "" {
		p.Add("subscribe.dir: 不能为空")
	}
	if hasControl(s.Dir) {
		p.Add("subscribe.dir: 含控制字符")
	}
	if len(s.Sources) > 16 {
		p.Add("subscribe.sources: 最多 16 个源（当前 %d）", len(s.Sources))
	}
	for i, src := range s.Sources {
		at := "subscribe.sources[" + strconv.Itoa(i) + "]"
		if strings.TrimSpace(src.Name) == "" {
			p.Add("%s.name: 不能为空", at)
		}
		if hasControl(src.Name) {
			p.Add("%s.name: 含控制字符", at)
		}
		raw := strings.TrimSpace(src.URL)
		if raw == "" {
			p.Add("%s.url: 不能为空", at)
			continue
		}
		if hasControl(raw) {
			p.Add("%s.url: 含控制字符", at)
			continue
		}
		lower := strings.ToLower(raw)
		if !strings.HasPrefix(lower, "https://") && !strings.HasPrefix(lower, "http://") &&
			!strings.HasPrefix(lower, "file://") && !strings.HasPrefix(raw, "/") {
			p.Add("%s.url: 只支持 http/https/file 或本地绝对路径", at)
		}
		if src.IntervalSec < 60 {
			p.Add("%s.interval_sec: 不能小于 60 秒（%d）", at, src.IntervalSec)
		}
		if src.IntervalSec > 30*24*3600 {
			p.Add("%s.interval_sec: 过大（%d）", at, src.IntervalSec)
		}
		if k := strings.TrimSpace(src.PublicKey); k != "" {
			b, err := base64.StdEncoding.DecodeString(k)
			if err != nil || len(b) != 32 {
				p.Add("%s.public_key: 必须是 base64 编码的 32 字节 Ed25519 公钥", at)
			}
		}
	}
}

// ValidateUpstream enforces the proxy target scheme: only http and https are
// dialable, everything else (file/gopher/dict/unix/...) is rejected instead of
// being handed to the HTTP client.
func ValidateUpstream(raw string) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return errors.New("必填，且不能为空")
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return errors.New("含空白字符")
	}
	u, err := url.Parse(s)
	if err != nil {
		return errors.New("URL 无法解析")
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
	case "":
		return errors.New("缺少协议，必须以 http:// 或 https:// 开头")
	default:
		return fmt.Errorf("协议 %q 不受支持（仅允许 http/https）", strings.ToLower(u.Scheme))
	}
	host := u.Hostname()
	if host == "" {
		return errors.New("缺少主机名")
	}
	if strings.ContainsAny(host, "/\\?#%") {
		return errors.New("主机名含非法字符")
	}
	if u.Port() != "" {
		n, err := strconv.Atoi(u.Port())
		if err != nil || n < 1 || n > 65535 {
			return errors.New("端口超出 1-65535")
		}
	}
	if u.Fragment != "" {
		return errors.New("不允许 URL fragment")
	}
	return nil
}

// ValidateUpstreamHost checks a custom Host[:port] header value sent to origin.
func ValidateUpstreamHost(raw string) error {
	h := strings.TrimSpace(raw)
	if h == "" {
		return nil
	}
	if len(h) > 255 || hasControl(h) || strings.ContainsAny(h, " \t\r\n/\\?#%@") {
		return errors.New("自定义回源 Host 含非法字符或超长")
	}
	host := h
	if strings.HasPrefix(h, "[") {
		hp, port, err := net.SplitHostPort(h)
		if err == nil {
			host = hp
			if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
				return errors.New("自定义回源 Host 端口超出 1-65535")
			}
		} else {
			host = strings.Trim(h, "[]")
		}
	} else if strings.Count(h, ":") == 1 {
		hp, port, err := net.SplitHostPort(h)
		if err != nil {
			return errors.New("自定义回源 Host 格式非法")
		}
		host = hp
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return errors.New("自定义回源 Host 端口超出 1-65535")
		}
	}
	if host == "" {
		return errors.New("自定义回源 Host 缺少主机名")
	}
	return nil
}

// EffectiveUpstreams returns the normalized list of upstream targets for a site,
// falling back to the legacy single Upstream field when Upstreams is empty.
func EffectiveUpstreams(s Site) []UpstreamTarget {
	if len(s.Upstreams) > 0 {
		out := make([]UpstreamTarget, 0, len(s.Upstreams))
		for _, t := range s.Upstreams {
			t.URL = strings.TrimSpace(t.URL)
			t.Host = strings.TrimSpace(t.Host)
			if t.Weight <= 0 {
				t.Weight = 1
			}
			if t.MaxFails <= 0 {
				t.MaxFails = 3
			}
			if t.FailTimeoutSec <= 0 {
				t.FailTimeoutSec = 30
			}
			out = append(out, t)
		}
		return out
	}
	if strings.TrimSpace(s.Upstream) == "" {
		return nil
	}
	return []UpstreamTarget{{
		URL:            strings.TrimSpace(s.Upstream),
		Weight:         1,
		MaxFails:       3,
		FailTimeoutSec: 30,
	}}
}

// ValidateSiteUpstreams validates legacy upstream, multi-target upstreams pool,
// custom upstream host, host mode, and load-balancing policy.
func ValidateSiteUpstreams(s *Site) error {
	if err := ValidateUpstreamHost(s.UpstreamHost); err != nil {
		return fmt.Errorf("upstream_host: %w", err)
	}
	switch strings.ToLower(strings.TrimSpace(s.UpstreamHostMode)) {
	case "", "upstream", "client", "custom":
	default:
		return fmt.Errorf("upstream_host_mode: 未知模式 %q（可选 upstream/client/custom）", s.UpstreamHostMode)
	}
	if strings.EqualFold(strings.TrimSpace(s.UpstreamHostMode), "custom") && strings.TrimSpace(s.UpstreamHost) == "" {
		return errors.New("upstream_host_mode 为 custom 时必须填写 upstream_host")
	}
	switch strings.ToLower(strings.TrimSpace(s.LoadBalance)) {
	case "", "weighted_round_robin", "wrr", "round_robin", "rr", "ip_hash", "least_conn", "random":
	default:
		return fmt.Errorf("load_balance: 未知均衡算法 %q（可选 weighted_round_robin/round_robin/ip_hash/least_conn/random）", s.LoadBalance)
	}
	if len(s.Upstreams) == 0 {
		if err := ValidateUpstream(s.Upstream); err != nil {
			return fmt.Errorf("upstream: %w", err)
		}
		return nil
	}
	if len(s.Upstreams) > 64 {
		return errors.New("upstreams: 单个站点最多配置 64 个回源地址")
	}
	enabledCount := 0
	for i, t := range s.Upstreams {
		if hasControl(t.URL) {
			return fmt.Errorf("upstreams[%d].url: 含控制字符", i)
		}
		if err := ValidateUpstream(t.URL); err != nil {
			return fmt.Errorf("upstreams[%d].url: %w", i, err)
		}
		if err := ValidateUpstreamHost(t.Host); err != nil {
			return fmt.Errorf("upstreams[%d].host: %w", i, err)
		}
		if t.Weight < 0 || t.Weight > 1000 {
			return fmt.Errorf("upstreams[%d].weight: 取值应在 1-1000（当前 %d）", i, t.Weight)
		}
		if t.MaxFails < 0 || t.MaxFails > 100 {
			return fmt.Errorf("upstreams[%d].max_fails: 取值应在 1-100", i)
		}
		if t.FailTimeoutSec < 0 || t.FailTimeoutSec > 3600 {
			return fmt.Errorf("upstreams[%d].fail_timeout_sec: 取值应在 1-3600", i)
		}
		if t.IsEnabled() {
			enabledCount++
		}
	}
	if enabledCount == 0 {
		return errors.New("upstreams: 至少需要保留 1 个启用的回源地址")
	}
	if strings.TrimSpace(s.Upstream) != "" {
		if err := ValidateUpstream(s.Upstream); err != nil {
			return fmt.Errorf("upstream: %w", err)
		}
	}
	return nil
}

// EffectiveAdminListen is the address the management plane really binds: the
// admin-specific field wins, the legacy server.admin_listen is the fallback.
func EffectiveAdminListen(c *Config) string {
	if a := strings.TrimSpace(c.Admin.Listen); a != "" {
		return a
	}
	return strings.TrimSpace(c.Server.AdminListen)
}

func validateCC(p *Problems, at string, c CC) {
	if c.RPS < 0 {
		p.Add("%s.rps: 不能为负数（%d）", at, c.RPS)
	}
	if c.Burst < 0 {
		p.Add("%s.burst: 不能为负数（%d）", at, c.Burst)
	}
	if c.WindowSec < 0 {
		p.Add("%s.window_sec: 不能为负数（%d）", at, c.WindowSec)
	}
	if c.ChallengeTTL < 0 {
		p.Add("%s.challenge_ttl: 不能为负数（%d）", at, c.ChallengeTTL)
	}
	if c.AutoBanSec < 0 {
		p.Add("%s.auto_ban_sec: 不能为负数（%d）", at, c.AutoBanSec)
	}
	if c.RPS > 1000000 {
		p.Add("%s.rps: 过大（%d，上限 1000000）", at, c.RPS)
	}
}

func validateRules(p *Problems, r RuleSet) {
	if r.InboundThreshold < 0 {
		p.Add("rules.inbound_threshold: 不能为负数（%d）", r.InboundThreshold)
	}
	if r.OutboundThreshold < 0 {
		p.Add("rules.outbound_threshold: 不能为负数（%d）", r.OutboundThreshold)
	}
	if r.BodyLimit < 0 {
		p.Add("rules.body_limit: 不能为负数（%d）", r.BodyLimit)
	}
	if r.MaxBodyScan < 0 {
		p.Add("rules.max_body_scan: 不能为负数（%d）", r.MaxBodyScan)
	}
	if r.BodyLimit > 0 && r.MaxBodyScan > r.BodyLimit {
		p.Add("rules.max_body_scan(%d) 不能大于 rules.body_limit(%d)", r.MaxBodyScan, r.BodyLimit)
	}
	if r.Paranoia < 0 || r.Paranoia > 4 {
		p.Add("rules.paranoia: 取值应在 0-4（当前 %d）", r.Paranoia)
	}
	for _, f := range r.Files {
		if strings.TrimSpace(f) == "" {
			p.Add("rules.files: 含空白路径")
		}
		if hasControl(f) {
			p.Add("rules.files: 路径含控制字符")
		}
	}
}

func validateServer(p *Problems, s Server) {
	if s.ReadTimeout < 0 {
		p.Add("server.read_timeout: 不能为负数（%d）", s.ReadTimeout)
	}
	if s.IdleTimeout < 0 {
		p.Add("server.idle_timeout: 不能为负数（%d）", s.IdleTimeout)
	}
	if s.MaxHeaderBytes < 0 {
		p.Add("server.max_header_bytes: 不能为负数（%d）", s.MaxHeaderBytes)
	}
	if s.MaxHeaderBytes > 8<<20 {
		p.Add("server.max_header_bytes: 过大（%d，上限 8MiB）", s.MaxHeaderBytes)
	}
	if hasControl(s.ProxyIPHeader) {
		p.Add("server.proxy_ip_header: 含控制字符")
	}
	for _, t := range s.TrustedProxies {
		if _, err := parsePrefixOrAddr(t); err != nil {
			p.Add("server.trusted_proxies: %q 不是合法 IP/CIDR", t)
		}
	}
	if s.AccessLog != "" && strings.ContainsAny(s.AccessLog, "\x00") {
		p.Add("server.access_log: 路径含 NUL")
	}
}

func validateAdmin(p *Problems, a Admin) {
	if (a.TLSCertFile == "") != (a.TLSKeyFile == "") {
		p.Add("admin: tls_cert_file 与 tls_key_file 必须同时配置")
	}
	if a.ProbeCAFile != "" && a.TLSCertFile == "" {
		p.Add("admin.probe_ca_file: 探针 mTLS 需要管理面 TLS 证书")
	}
	for _, path := range []string{a.TLSCertFile, a.TLSKeyFile, a.ProbeCAFile} {
		if hasControl(path) {
			p.Add("admin: TLS 文件路径含控制字符")
		}
	}
	if strings.TrimSpace(a.User) == "" {
		p.Add("admin.user: 不能为空")
	}
	if hasControl(a.User) || hasControl(a.Password) {
		p.Add("admin: user/password 含控制字符")
	}
	if strings.Contains(a.User, ":") {
		p.Add("admin.user: 不能包含冒号（Basic 认证分隔符）")
	}
	for _, c := range a.ManagementAllowedCIDR {
		if _, err := parsePrefixOrAddr(c); err != nil {
			p.Add("admin.management_allowed_cidr: %q 不是合法 IP/CIDR", c)
		}
	}
}

// listener is one address the process will bind.
type listener struct {
	field string
	addr  string
}

func listeners(c *Config) []listener {
	var out []listener
	for _, a := range strings.Split(c.Server.HTTPListen, ",") {
		if t := strings.TrimSpace(a); t != "" {
			out = append(out, listener{"server.http_listen", t})
		}
	}
	for _, a := range strings.Split(c.Server.HTTPSListen, ",") {
		if t := strings.TrimSpace(a); t != "" {
			out = append(out, listener{"server.https_listen", t})
		}
	}
	if adm := EffectiveAdminListen(c); adm != "" {
		out = append(out, listener{"admin.listen", adm})
	}
	return out
}

func validateListeners(p *Problems, c *Config) {
	ls := listeners(c)
	hasData := false
	for _, l := range ls {
		if l.field == "server.http_listen" || l.field == "server.https_listen" {
			hasData = true
			break
		}
	}
	if !hasData {
		p.Add("server: http_listen 与 https_listen 至少开一个")
	}
	type bound struct {
		field string
		host  string
		port  string
	}
	var taken []bound
	for _, l := range ls {
		if l.addr == "" {
			continue
		}
		host, port, err := net.SplitHostPort(l.addr)
		if err != nil {
			p.Add("%s: %q 不是合法的 host:port", l.field, l.addr)
			continue
		}
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			p.Add("%s: 端口 %q 超出 1-65535", l.field, port)
			continue
		}
		host = strings.Trim(host, "[]")
		wild := host == "" || host == "0.0.0.0" || host == "::"
		for _, t := range taken {
			tWild := t.host == "" || t.host == "0.0.0.0" || t.host == "::"
			if t.port == port && (wild || tWild || strings.EqualFold(t.host, host)) {
				p.Add("%s 与 %s 监听同一端口 %s（会互相抢占）", l.field, t.field, port)
			}
		}
		taken = append(taken, bound{l.field, host, port})
	}
	// 数据面与管理面同端口已被上面覆盖；此处再校验裸端口写法。
	for _, l := range ls {
		// 空地址代表"该监听面关闭"（例如只跑 HTTP 时不配 https_listen），
		// 是否至少开一个面由前面的检查负责，这里只校验已配置的写法。
		if l.addr == "" {
			continue
		}
		if !strings.Contains(l.addr, ":") {
			p.Add("%s: %q 缺少端口", l.field, l.addr)
		}
	}
}

func parsePrefixOrAddr(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", errors.New("empty")
	}
	if strings.Contains(s, "/") {
		if _, err := netip.ParsePrefix(s); err != nil {
			return "", err
		}
		return s, nil
	}
	if _, err := netip.ParseAddr(s); err != nil {
		return "", err
	}
	return s, nil
}

func hasControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}
