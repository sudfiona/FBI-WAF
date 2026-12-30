package config

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"fbiwaf/internal/apishield"
	"fbiwaf/internal/bot"
	"fbiwaf/internal/fusion"
	"fbiwaf/internal/responsepage"
)

// Mode is the per-site enforcement mode.
type Mode string

// Version is the product version reported by the CLI and console.
const Version = "2.3.0"

// DefaultBodyLimit is the default request-body inspection window required by
// the fusion gateway contract. Explicit per-deployment limits remain honored.
const DefaultBodyLimit = 8 << 20

const (
	ModeOff     Mode = "off"     // passthrough, still counts traffic
	ModeMonitor Mode = "monitor" // log only
	ModeBlock   Mode = "block"   // log + block
)

// SSL holds cert material locations for both ends of a site.
type SSL struct {
	CertFile string `json:"cert_file"`
	KeyFile  string `json:"key_file"`
	// BackendTLSInsecure disables upstream certificate verification.
	BackendTLSInsecure bool `json:"backend_tls_insecure"`
}

// CC is the challenge / rate-limit policy of a site or global fallback.
type CC struct {
	Enabled             bool `json:"enabled"`
	RPS                 int  `json:"rps"`
	Burst               int  `json:"burst"`
	WindowSec           int  `json:"window_sec"`
	Challenge           bool `json:"challenge"`
	ChallengeTTL        int  `json:"challenge_ttl"`
	BotVerify           bool `json:"bot_verify"`
	AutoBanSec          int  `json:"auto_ban_sec"`
	MaxBanSec           int  `json:"max_ban_sec,omitempty"`
	UnderAttack         bool `json:"under_attack,omitempty"`
	AutoUnderAttackRPS  int  `json:"auto_under_attack_rps,omitempty"`
	AdaptiveDifficulty  bool `json:"adaptive_difficulty,omitempty"`
	MaxConnsPerIP       int  `json:"max_conns_per_ip,omitempty"`
	ErrorFloodThreshold int  `json:"error_flood_threshold,omitempty"`
	HotURIRPS           int  `json:"hot_uri_rps,omitempty"`
	SubnetRPS           int  `json:"subnet_rps,omitempty"`
	EscalatingBan       bool `json:"escalating_ban,omitempty"`
	StaticBypass        bool `json:"static_bypass,omitempty"`
}

// PageShieldConfig configures client-side Magecart script monitoring,
// Cookie security hardening (HttpOnly/Secure/SameSite), and CSP/Permissions-Policy.
type PageShieldConfig struct {
	Enabled                bool     `json:"enabled"`
	HardenCookies          bool     `json:"harden_cookies,omitempty"`
	CookieSameSite         string   `json:"cookie_same_site,omitempty"` // Lax | Strict | None
	ContentSecurityPolicy  string   `json:"content_security_policy,omitempty"`
	CSPReportOnly          bool     `json:"csp_report_only,omitempty"`
	PermissionsPolicy      string   `json:"permissions_policy,omitempty"`
	MonitorExternalScripts bool     `json:"monitor_external_scripts,omitempty"`
	BlockUnauthorized      bool     `json:"block_unauthorized_scripts,omitempty"`
	AllowedScriptDomains   []string `json:"allowed_script_domains,omitempty"`
}

// UploadGuardConfig controls multipart upload magic-byte, polyglot, and SVG XSS inspection.
type UploadGuardConfig struct {
	Enabled     bool `json:"enabled"`
	ObserveOnly bool `json:"observe_only,omitempty"`
}

// UpstreamTarget defines one backend origin server inside a site's load-balanced pool.
// A site may mix http:// and https:// targets across arbitrary ports in the same pool.
type UpstreamTarget struct {
	URL            string `json:"url"`                        // e.g. http://10.0.1.10:8080 or https://10.0.1.11:8443
	Weight         int    `json:"weight,omitempty"`           // default 1 (1..1000)
	Host           string `json:"host,omitempty"`             // optional per-target custom Host header (and HTTPS SNI)
	Backup         bool   `json:"backup,omitempty"`           // standby target used only when all primary targets fail
	MaxFails       int    `json:"max_fails,omitempty"`        // consecutive failures before passive trip (default 3)
	FailTimeoutSec int    `json:"fail_timeout_sec,omitempty"` // passive cooldown seconds (default 30)
	Enabled        *bool  `json:"enabled,omitempty"`          // nil or true => enabled; false => disabled/drained
}

// IsEnabled reports whether the upstream target participates in load balancing.
func (u UpstreamTarget) IsEnabled() bool {
	return u.Enabled == nil || *u.Enabled
}

// Site is one protected virtual host.
type Site struct {
	ID               string           `json:"id"`
	Name             string           `json:"name"`
	Domains          []string         `json:"domains"`
	Upstream         string           `json:"upstream"`
	Upstreams        []UpstreamTarget `json:"upstreams,omitempty"`          // multi-port, mixed HTTP/HTTPS origin pool
	UpstreamHost     string           `json:"upstream_host,omitempty"`      // custom Host header sent to origin (and HTTPS SNI)
	UpstreamHostMode string           `json:"upstream_host_mode,omitempty"` // ""|"upstream"|"client"|"custom"
	LoadBalance      string           `json:"load_balance,omitempty"`       // weighted_round_robin|round_robin|ip_hash|least_conn|random
	Mode             Mode             `json:"mode"`
	Whitelist  []string `json:"whitelist"`
	SSL        SSL      `json:"ssl"`
	Dynamic           bool     `json:"dynamic"`
	LinkCrypt         bool     `json:"link_crypt"`
	Tamper            bool     `json:"tamper"`
	TamperAutoRestore bool     `json:"tamper_auto_restore,omitempty"`
	TamperGlob        []string `json:"tamper_glob"`
	CMSProfiles       []string `json:"cms_profiles,omitempty"`
	Hotlink    Hotlink  `json:"hotlink,omitempty"`
	CC         CC       `json:"cc"`
	Tags       []string `json:"tags"`
	// TenantID empty means the implicit default tenant for legacy sites.
	TenantID string `json:"tenant_id,omitempty"`
	// ResponsePages nil inherits the global pages; an explicit object replaces
	// the whole global setting, with empty fields using built-in defaults.
	ResponsePages *responsepage.Config `json:"response_pages,omitempty"`
	// Fusion is nil for legacy configurations; an explicit snapshot enables the
	// unified evidence scheduler without silently changing an existing site.
	Fusion           *fusion.Policy          `json:"fusion,omitempty"`
	RunMode          string                  `json:"run_mode,omitempty"`
	WaitingRoom      *WaitingRoomConfig      `json:"waiting_room,omitempty"`
	RateLimit        *RateLimitConfig        `json:"rate_limit,omitempty"`
	ReplayProtection *ReplayProtectionConfig `json:"replay_protection,omitempty"`
	CustomRules      []CustomRule            `json:"custom_rules,omitempty"`
	SiteAuth         *SiteAuthConfig         `json:"site_auth,omitempty"`
	Maintenance      *MaintenanceConfig      `json:"maintenance,omitempty"`
	SemanticModules  *SemanticModulesConfig  `json:"semantic_modules,omitempty"`
	// 17C.17 A04/A05/A06 Application Management Enhancements
	ForceHTTPS       bool              `json:"force_https,omitempty"`
	OriginAuthSecret string            `json:"origin_auth_secret,omitempty"` // httpwaf2.0 HMAC origin-cloaking shared key
	UpstreamType     string            `json:"upstream_type,omitempty"`      // proxy|static|redirect
	StaticRoot     string `json:"static_root,omitempty"`     // local directory when upstream_type=="static"
	RedirectTarget string             `json:"redirect_target,omitempty"` // target URL/path when upstream_type=="redirect"
	RedirectCode   int                `json:"redirect_code,omitempty"`   // 301|302
	Guards         *SiteGuardsConfig  `json:"guards,omitempty"`
	APIShield      *apishield.Config  `json:"api_shield,omitempty"`
	BotRisk        *bot.RiskPolicy    `json:"bot_risk,omitempty"`
	PageShield     *PageShieldConfig  `json:"page_shield,omitempty"`
	UploadGuard    *UploadGuardConfig `json:"upload_guard,omitempty"`
}

// RuleSet configures the detection engine.
type RuleSet struct {
	Files             []string `json:"files"`
	Paranoia          int      `json:"paranoia"`
	InboundThreshold  int      `json:"inbound_threshold"`
	OutboundThreshold int      `json:"outbound_threshold"`
	BodyLimit         int      `json:"body_limit"`
	MaxBodyScan       int      `json:"max_body_scan"`
	Semantic          bool     `json:"semantic"`
	AuditOnly         bool     `json:"audit_only"`
	// OutboundSemanticMinScore 是响应侧语义拦截门限：只有足够确定的出站
	// payload（如响应体里的脚本外带）才拦，普通页面里的 DOM sink 只记审计。
	// 0 表示用默认值 8。
	OutboundSemanticMinScore int `json:"outbound_semantic_min_score"`
	// Disabled 是控制台上被停用的规则 id。引擎加载时照常解析，运行时跳过，
	// 这样停用一条规则不需要重写规则文件。
	Disabled []string `json:"disabled"`
}

// ACL is the global access-control configuration.
type ACL struct {
	IPBlacklist   []string `json:"ip_blacklist"`
	IPWhitelist   []string `json:"ip_whitelist"`
	CountryBlock  []string `json:"country_block"`
	CountryAllow  []string `json:"country_allow"`
	UABlacklist   []string `json:"ua_blacklist"`
	MethodDeny    []string `json:"method_deny"`
	PathBlacklist []string `json:"path_blacklist"`
	Honeypots     []string `json:"honeypots"`
}

// Audit configures event storage.
type Audit struct {
	Dir        string `json:"dir"`
	RetainDays int    `json:"retain_days"`
	MaxEvents  int    `json:"max_events"`
	StoreBody  bool   `json:"store_body"`
	// MaxMB 是单个审计文件的大小上限；到点就切到 audit-YYYY-MM-DD.N.log。
	// 0 表示只按天切分（旧行为）。
	MaxMB int `json:"max_mb"`
	// Compress 让轮转后的历史文件在后台 gzip。
	Compress bool `json:"compress"`
	// MaxEventsPerSec 限制落盘速率（条/秒）。超过后对非拦截事件按 1/20 降采样，
	// deny/drop/blocked-response 全量保留。0 表示不限速。
	MaxEventsPerSec int `json:"max_events_per_sec"`
	// MaxTotalMB 是整个审计目录（含 .gz）的硬上限，超出后删最旧文件。
	// 0 表示不限。
	MaxTotalMB int `json:"max_total_mb"`
}

// SubscribeSource is one remote rule/asset channel.
type SubscribeSource struct {
	Name string `json:"name"`
	URL  string `json:"url"`
	// PublicKey 是 Ed25519 公钥的 base64（32 字节原始值）。留空表示只校验
	// sha256 清单，不验签 —— 仅用于完全可信的内网源。
	PublicKey string `json:"public_key"`
	Enabled   bool   `json:"enabled"`
	// IntervalSec 是最短拉取间隔。
	IntervalSec int `json:"interval_sec"`
}

// Subscribe configures the online rule/asset updater.
type Subscribe struct {
	Enabled bool              `json:"enabled"`
	Sources []SubscribeSource `json:"sources"`
	// Channel 是订阅通道：stable / beta。
	Channel string `json:"channel"`
	// AutoApply 为真时拉到新版本直接生效，否则只下载到暂存区等人点应用。
	AutoApply bool `json:"auto_apply"`
	// Dir 是订阅内容的落盘目录。
	Dir string `json:"dir"`
}

// Admin configures the management plane.
type Admin struct {
	Listen      string `json:"listen"`
	User        string `json:"user"`
	Password    string `json:"password"`
	Secret      string `json:"secret"`
	APIToken    string `json:"api_token,omitempty"`
	TLSCertFile string `json:"tls_cert_file,omitempty"`
	TLSKeyFile  string `json:"tls_key_file,omitempty"`
	ProbeCAFile string `json:"probe_ca_file,omitempty"`
	// AllowPlain permits a plaintext password. It exists for throwaway lab
	// boxes only; a bcrypt hash ($2a$/$2b$/$2y$) is always preferred.
	AllowPlain bool `json:"allow_plain"`
	// ManagementAllowedCIDR restricts who can reach the API.
	ManagementAllowedCIDR []string `json:"management_allowed_cidr"`
}

// Server holds listener settings.
type Server struct {
	HTTPListen     string   `json:"http_listen"`
	HTTPSListen    string   `json:"https_listen"`
	AdminListen    string   `json:"admin_listen"`
	ProxyIPHeader  string   `json:"proxy_ip_header"`
	TrustedProxies []string `json:"trusted_proxies"`
	ReadTimeout    int      `json:"read_timeout"`
	IdleTimeout    int      `json:"idle_timeout"`
	MaxHeaderBytes int      `json:"max_header_bytes"`
	AccessLog      string   `json:"access_log"`
	BlockPage      string   `json:"block_page"`
}

// Geo configures the IP database.
type Geo struct {
	MMDB   string `json:"mmdb"`
	Enable bool   `json:"enable"`
}

// Config is the whole product configuration.
type Config struct {
	// Version is informational only; it keeps the shipped sample files
	// (which carry a "version" key) loadable under DisallowUnknownFields.
	Version       string              `json:"version"`
	Server        Server              `json:"server"`
	Sites         []Site              `json:"sites"`
	Tenants       []Tenant            `json:"tenants,omitempty"`
	Accounts      []ManagementAccount `json:"accounts,omitempty"`
	UserGroups    []UserGroup         `json:"user_groups,omitempty"`
	ConsoleUsers  []ConsoleUser       `json:"console_users,omitempty"`
	Mode          Mode                `json:"mode"`
	Rules           RuleSet                `json:"rules"`
	SemanticModules *SemanticModulesConfig `json:"semantic_modules,omitempty"`
	SecLang         *SecLangConfig         `json:"seclang,omitempty"`
	AIProvider      *AIProviderConfig      `json:"ai_provider,omitempty"`
	CC             CC                 `json:"cc"`
	APIShield      *apishield.Config  `json:"api_shield,omitempty"`
	BotRisk        *bot.RiskPolicy    `json:"bot_risk,omitempty"`
	PageShield     *PageShieldConfig  `json:"page_shield,omitempty"`
	UploadGuard    *UploadGuardConfig `json:"upload_guard,omitempty"`
	RateLimit      *RateLimitConfig   `json:"rate_limit,omitempty"`
	CustomRules   []CustomRule        `json:"custom_rules,omitempty"`
	IPGroups      []IPGroup           `json:"ip_groups,omitempty"`
	ACLPolicy     *ACLPolicy          `json:"acl_policy,omitempty"`
	ACL           ACL                 `json:"acl"`
	Audit         Audit               `json:"audit"`
	Admin         Admin               `json:"admin"`
	Geo           Geo                 `json:"geo"`
	Subscribe     Subscribe           `json:"subscribe"`
	Webhook        Webhook               `json:"webhook"`
	Syslog         *SyslogConfig         `json:"syslog,omitempty"`
	DataRetention  *DataRetentionConfig  `json:"data_retention,omitempty"`
	NotifyRules    []NotifyRule          `json:"notify_rules,omitempty"`
	NotifyChannels *NotifyChannelsConfig `json:"notify_channels,omitempty"`
	ResponsePages  responsepage.Config   `json:"response_pages,omitempty"`
	// SemanticModels is optional; absent modes use the built-in syntax detector.
	SemanticModels map[string]SemanticModel `json:"semantic_models,omitempty"`
	// FeedbackDir enables private, bounded analyst sample archives across restarts.
	FeedbackDir string `json:"feedback_dir,omitempty"`
	// PolicyStateDir enables durable controller revisions; startup-only, one writer.
	PolicyStateDir string     `json:"policy_state_dir,omitempty"`
	Evidence       Evidence   `json:"evidence,omitempty"`
	PolicySync     PolicySync `json:"policy_sync,omitempty"`
	Cluster        Cluster    `json:"cluster,omitempty"`
	Sync           struct {
		Enabled bool   `json:"enabled"`
		Peer    string `json:"peer"`
		Token   string `json:"token"`
	} `json:"sync"`
}

// Cluster configures an independent node-heartbeat mTLS transport.
type Cluster struct {
	Enabled          bool     `json:"enabled"`
	PublisherEnabled bool     `json:"publisher_enabled,omitempty"`
	Listen           string   `json:"listen,omitempty"`
	CertFile         string   `json:"cert_file,omitempty"`
	KeyFile          string   `json:"key_file,omitempty"`
	ClientCAFile     string   `json:"client_ca_file,omitempty"`
	ID               string   `json:"id,omitempty"`
	AllowedNodeIDs   []string `json:"allowed_node_ids,omitempty"`
	Endpoint         string   `json:"endpoint,omitempty"`
	ServerName       string   `json:"server_name,omitempty"`
	NodeID           string   `json:"node_id,omitempty"`
	NodeCertFile     string   `json:"node_cert_file,omitempty"`
	NodeKeyFile      string   `json:"node_key_file,omitempty"`
	ServerCAFile     string   `json:"server_ca_file,omitempty"`
	MaxNodes         int      `json:"max_nodes,omitempty"`
	TTLSeconds       int      `json:"ttl_seconds,omitempty"`
}

var (
	mu      sync.RWMutex
	current *Config
	pathOf  string
)

// Default returns a runnable baseline configuration.
func Default() *Config {
	return &Config{
		Version: Version,
		Mode:    ModeBlock,
		Server: Server{
			HTTPListen:     "0.0.0.0:80",
			HTTPSListen:    "0.0.0.0:443",
			AdminListen:    "127.0.0.1:9443",
			ProxyIPHeader:  "X-Forwarded-For",
			ReadTimeout:    30,
			IdleTimeout:    90,
			MaxHeaderBytes: 32 << 10,
			BlockPage:      "",
		},
		Rules: RuleSet{
			Files:             []string{"rules/default.conf"},
			Paranoia:          2,
			InboundThreshold:  5,
			OutboundThreshold: 4,
			BodyLimit:         DefaultBodyLimit,
			MaxBodyScan:       524288,
			Semantic:          true,
		},
		CC: CC{Enabled: true, RPS: 100, Burst: 200, WindowSec: 10, Challenge: true, ChallengeTTL: 1800, BotVerify: true, AutoBanSec: 600},
		ACL: ACL{
			MethodDeny: []string{"TRACE", "TRACK"},
			Honeypots:  []string{"/.env", "/wp-config.php", "/phpmyadmin", "/.git/config"},
		},
		Audit: Audit{Dir: "logs", RetainDays: 30, MaxEvents: 20000, StoreBody: false},
		// No shipped credentials: the startup gate refuses to boot until the
		// operator sets a bcrypt hash and a fresh secret.
		Admin:   Admin{Listen: "127.0.0.1:9443", User: "admin"},
		Geo:     Geo{Enable: false},
		Webhook: Webhook{MaxRetries: 3},
		Subscribe: Subscribe{
			Channel:   "stable",
			AutoApply: false,
			Dir:       "data/subscribe",
		},
	}
}

// Load reads and validates the configuration at p.
//
// A missing file is reported verbatim (*os.PathError wrapping os.ErrNotExist)
// so the caller decides whether to write a template. Parse and validation
// failures never touch the file on disk: a typo must not silently replace a
// hardened configuration with defaults.
func Load(p string) (*Config, error) {
	if p == "" {
		return nil, errors.New("config path unset")
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	c, err := Decode(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	store(c, p)
	return c, nil
}

// Decode parses one JSON document into a Config. Unknown fields are an error
// (a misspelled key must not be silently ignored), validation happens before
// normalization so explicit bad values are reported instead of defaulted.
func Decode(b []byte) (*Config, error) {
	c := Default()
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(c); err != nil {
		return nil, describeJSONError(err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("配置文件尾部存在多余内容")
	}
	if err := Validate(c); err != nil {
		return nil, err
	}
	c.normalize()
	return c, nil
}

func describeJSONError(err error) error {
	var field string
	var typeErr *json.UnmarshalTypeError
	msg := err.Error()
	switch {
	case errors.As(err, &typeErr):
		return fmt.Errorf("字段 %s 类型不匹配（期望 %s，实际 %s）", typeErr.Field, typeErr.Type, typeErr.Value)
	case strings.HasPrefix(msg, "json: unknown field "):
		field = strings.Trim(strings.TrimPrefix(msg, "json: unknown field "), `"`)
		return fmt.Errorf("未知配置字段 %q（检查拼写，未知字段会被忽略会掩盖配置错误）", field)
	default:
		return fmt.Errorf("JSON 解析失败: %w", err)
	}
}

// Save validates c and atomically writes it to p.
func Save(c *Config, p string) error {
	if p == "" {
		p = Path()
	}
	if p == "" {
		return errors.New("config path unset")
	}
	if err := Validate(c); err != nil {
		return err
	}
	return writeFile(c, p)
}

// WriteDefault writes the template configuration without validating it: the
// template intentionally carries no credentials so the startup gate rejects it
// until the operator edits the file.
func WriteDefault(p string) error {
	if p == "" {
		return errors.New("config path unset")
	}
	return writeFile(Default(), p)
}

func writeFile(c *Config, p string) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	dir := filepath.Dir(p)
	if dir != "." {
		// The file holds a bcrypt hash and the link-crypt secret.
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	f, err := os.CreateTemp(dir, filepath.Base(p)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := func() {
		_ = f.Close()
		_ = os.Remove(tmp)
	}
	if err := f.Chmod(0o600); err != nil {
		cleanup()
		return err
	}
	if _, err := f.Write(b); err != nil {
		cleanup()
		return err
	}
	if err := f.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, p); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func store(c *Config, p string) {
	mu.Lock()
	current = c
	pathOf = p
	mu.Unlock()
}

// Get returns the live configuration.
func Get() *Config {
	mu.RLock()
	defer mu.RUnlock()
	return current
}

// Set replaces the live configuration and persists it.
func Set(c *Config) error {
	if err := Validate(c); err != nil {
		return err
	}
	c.normalize()
	if err := writeFile(c, Path()); err != nil {
		return err
	}
	store(c, Path())
	return nil
}

// Path returns the config file path.
func Path() string {
	mu.RLock()
	defer mu.RUnlock()
	return pathOf
}

// GenerateSecret returns a fresh 32-byte secret, base64 encoded.
func GenerateSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

func (c *Config) normalize() {
	if c.Server.AdminListen == "" {
		c.Server.AdminListen = "127.0.0.1:9443"
	}
	if c.Server.ReadTimeout <= 0 {
		c.Server.ReadTimeout = 30
	}
	if c.Server.IdleTimeout <= 0 {
		c.Server.IdleTimeout = 90
	}
	if c.Server.MaxHeaderBytes <= 0 {
		c.Server.MaxHeaderBytes = 32 << 10
	}
	if c.Mode == "" {
		c.Mode = ModeBlock
	}
	if c.CC.RPS <= 0 {
		c.CC.RPS = 100
	}
	if c.CC.Burst <= 0 {
		c.CC.Burst = c.CC.RPS * 2
	}
	if c.CC.WindowSec <= 0 {
		c.CC.WindowSec = 10
	}
	if c.CC.AutoBanSec <= 0 {
		c.CC.AutoBanSec = 600
	}
	if c.CC.ChallengeTTL <= 0 {
		c.CC.ChallengeTTL = 1800
	}
	if c.Rules.BodyLimit <= 0 {
		c.Rules.BodyLimit = DefaultBodyLimit
	}
	if c.Rules.MaxBodyScan <= 0 {
		c.Rules.MaxBodyScan = c.Rules.BodyLimit
	}
	if c.Rules.InboundThreshold <= 0 {
		c.Rules.InboundThreshold = 5
	}
	if c.Rules.OutboundThreshold <= 0 {
		c.Rules.OutboundThreshold = 4
	}
	if c.Rules.Paranoia <= 0 {
		c.Rules.Paranoia = 1
	}
	for i := range c.Sites {
		s := &c.Sites[i]
		if s.Mode == "" {
			s.Mode = ModeBlock
		}
		if s.ID == "" {
			s.ID = s.Name
		}
		if s.CC.RPS == 0 {
			s.CC.RPS = 100
		}
		if s.CC.Burst == 0 {
			s.CC.Burst = 200
		}
		if s.CC.WindowSec == 0 {
			s.CC.WindowSec = 10
		}
		if s.CC.AutoBanSec == 0 {
			s.CC.AutoBanSec = 600
		}
		if s.CC.ChallengeTTL == 0 {
			s.CC.ChallengeTTL = 1800
		}
	}
	if c.Audit.MaxEvents <= 0 {
		c.Audit.MaxEvents = 20000
	}
	if c.Subscribe.Channel == "" {
		c.Subscribe.Channel = "stable"
	}
	if c.Subscribe.Dir == "" {
		c.Subscribe.Dir = "data/subscribe"
	}
	for i := range c.Subscribe.Sources {
		if c.Subscribe.Sources[i].IntervalSec <= 0 {
			c.Subscribe.Sources[i].IntervalSec = 3600
		}
	}
}

// SiteByID finds a site by id.
func (c *Config) SiteByID(id string) *Site {
	for i := range c.Sites {
		if c.Sites[i].ID == id {
			return &c.Sites[i]
		}
	}
	return nil
}
