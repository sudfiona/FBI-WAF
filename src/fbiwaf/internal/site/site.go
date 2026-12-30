package site

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"fbiwaf/internal/acme"
	"fbiwaf/internal/analytics"
	"fbiwaf/internal/apishield"
	"fbiwaf/internal/audit"
	"fbiwaf/internal/autoevolve"
	"fbiwaf/internal/baseline"
	"fbiwaf/internal/bot"
	"fbiwaf/internal/cc"
	"fbiwaf/internal/cmsprofile"
	"fbiwaf/internal/config"
	"fbiwaf/internal/customrules"
	"fbiwaf/internal/dynamic"
	"fbiwaf/internal/evidence"
	"fbiwaf/internal/feedhub"
	"fbiwaf/internal/fusion"
	"fbiwaf/internal/geoip"
	"fbiwaf/internal/ipgroups"
	"fbiwaf/internal/policyir"
	"fbiwaf/internal/replay"
	"fbiwaf/internal/responsepage"
	"fbiwaf/internal/rules"
	"fbiwaf/internal/semantic"
	"fbiwaf/internal/siteauth"
	"fbiwaf/internal/syslog"
	"fbiwaf/internal/tx"
	"fbiwaf/internal/waitingroom"
	"fbiwaf/internal/zeroday"
)

var copyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 64<<10)
		return &b
	},
}

type wildcardSite struct {
	suffix string
	site   *Site
}

// runtimeSnapshot is an immutable hot-path view published atomically on reload
// so PickSite, Config, trustedPrefixes, and Sites run lock-free in O(1).
type runtimeSnapshot struct {
	cfg           *config.Config
	sites         []*Site
	trustd        []netip.Prefix
	acl           compiledACL
	globalRL      *cc.RateLimiter
	globalCR      *customrules.Engine
	exactSites    map[string]*Site
	wildcardSites []wildcardSite
	fallbackSite  *Site
}

func buildRuntimeSnapshot(cfg *config.Config, sites []*Site, trustd []netip.Prefix, globalRL *cc.RateLimiter, globalCR *customrules.Engine) *runtimeSnapshot {
	exact := make(map[string]*Site, len(sites)*2)
	var wildcards []wildcardSite
	var fallback *Site
	for _, s := range sites {
		for _, raw := range s.Cfg.Domains {
			d := strings.ToLower(strings.TrimSpace(raw))
			if d == "" {
				continue
			}
			if d == "*" {
				if fallback == nil {
					fallback = s
				}
				continue
			}
			if strings.HasPrefix(d, "*.") {
				wildcards = append(wildcards, wildcardSite{suffix: d[1:], site: s})
				continue
			}
			if _, exists := exact[d]; !exists {
				exact[d] = s
			}
		}
	}
	var aclCfg config.ACL
	if cfg != nil {
		aclCfg = cfg.ACL
	}
	return &runtimeSnapshot{
		cfg:           cfg,
		sites:         sites,
		trustd:        trustd,
		acl:           compileGlobalACL(aclCfg),
		globalRL:      globalRL,
		globalCR:      globalCR,
		exactSites:    exact,
		wildcardSites: wildcards,
		fallbackSite:  fallback,
	}
}

func buildCCConfig(lim, fallback config.CC, secret string, disableAutoBan bool) cc.Config {
	rps := lim.RPS
	if rps <= 0 {
		rps = fallback.RPS
	}
	burst := lim.Burst
	if burst <= 0 {
		burst = fallback.Burst
	}
	winSec := lim.WindowSec
	if winSec <= 0 {
		winSec = fallback.WindowSec
	}
	autoBanSec := lim.AutoBanSec
	if autoBanSec <= 0 && lim.AutoBanSec == 0 {
		autoBanSec = fallback.AutoBanSec
	}
	if autoBanSec < 0 || disableAutoBan {
		autoBanSec = 0
	}
	maxBanSec := lim.MaxBanSec
	if maxBanSec <= 0 {
		maxBanSec = fallback.MaxBanSec
	}
	chalTTL := lim.ChallengeTTL
	if chalTTL <= 0 {
		chalTTL = fallback.ChallengeTTL
	}
	autoUA := lim.AutoUnderAttackRPS
	if autoUA <= 0 {
		autoUA = fallback.AutoUnderAttackRPS
	}
	maxConns := lim.MaxConnsPerIP
	if maxConns <= 0 {
		maxConns = fallback.MaxConnsPerIP
	}
	errFlood := lim.ErrorFloodThreshold
	if errFlood <= 0 {
		errFlood = fallback.ErrorFloodThreshold
	}
	hotURI := lim.HotURIRPS
	if hotURI <= 0 {
		hotURI = fallback.HotURIRPS
	}
	subnetRPS := lim.SubnetRPS
	if subnetRPS <= 0 {
		subnetRPS = fallback.SubnetRPS
	}
	return cc.Config{
		RPS:                 rps,
		Burst:               burst,
		Window:              time.Duration(winSec) * time.Second,
		AutoBan:             time.Duration(autoBanSec) * time.Second,
		MaxBan:              time.Duration(maxBanSec) * time.Second,
		Challenge:           time.Duration(chalTTL) * time.Second,
		Secret:              []byte(secret),
		UnderAttack:         lim.UnderAttack || fallback.UnderAttack,
		AutoUnderAttackRPS:  autoUA,
		AdaptiveDifficulty:  lim.AdaptiveDifficulty || fallback.AdaptiveDifficulty,
		MaxConnsPerIP:       maxConns,
		ErrorFloodThreshold: errFlood,
		HotURIRPS:           hotURI,
		SubnetRPS:           subnetRPS,
		EscalatingBan:       lim.EscalatingBan || fallback.EscalatingBan,
		StaticBypass:        lim.StaticBypass || fallback.StaticBypass,
	}
}

// Runtime wires the engine to configuration.
type Runtime struct {
	mu             sync.RWMutex
	reloadMu       sync.Mutex
	policyReady    bool
	snap           atomic.Pointer[runtimeSnapshot]
	linkSecret     string
	cfg            *config.Config
	engine         *rules.Engine
	dyn            *dynamic.Engine
	log            *audit.Logger
	ccm            *cc.Manager
	globalRL       *cc.RateLimiter           // 17C.3 全局频率限制器
	globalCR       *customrules.Engine       // 17C.8 全局自定义规则引擎
	penalties      *customrules.PenaltyTable // 17C.8 / C03 惩罚列表
	ipGroups       *ipgroups.Manager         // 17C.10 IP 组与恶意 JA4 情报
	siteAuth       *siteauth.Manager         // 17C.7 站点身份认证与统一 SSO
	syslogSender   *syslog.Sender            // 17C.14.3 Syslog RFC5424 外发
	acmeMgr        *acme.Manager             // 17.1 ACME (Let's Encrypt) 自动签发与续签
	feedHub        *feedhub.Hub              // 第 8 章 权威开源规则订阅中心与自动合并
	analytics      *analytics.Collector      // 17C.12/17C.13 流量分析与安全态势大屏
	policyIR       *policyir.Store           // 统一策略 IR 与 RCU 原子快照
	cms            *cmsprofile.Registry      // 26+ CMS / OA / 中间件专项虚拟补丁
	geo            *geoip.Engine             // 离线 GeoIP 与云厂商 IDC 访问控制
	spider         *bot.SpiderVerifier       // 假蜘蛛 rDNS 反向校验与蜘蛛池
	tamperRestore  *TamperRestoreStore       // 防篡改可信静态副本自动恢复缓存
	baselineEng    *baseline.Engine          // Phase 4 统计行为基线、自学习白名单与 RASP 联动
	autoEvolve     *autoevolve.Engine        // 全防御自学习与自迭代免疫内核
	zeroDay        *zeroday.Shield           // 6 层无签名 0day 纵深免疫防线
	apiShield      *apishield.Shield         // 全局 API Shield（GraphQL/JWT/OpenAPI/影子 API）
	botRisk        *bot.RiskEngine           // 多信号 Bot 风险评分与 ATO 撞库防护
	sites          []*Site
	trustd         []netip.Prefix // 可信代理网段（server.trusted_proxies）
	fusion         *fusion.Center
	semanticModels semanticModelRuntime
	ruleDetect     func(*tx.Transaction, int, func(string, string) bool)
	draining       atomic.Bool
	inFlight       atomic.Int64
	evidenceStore  *evidence.Store
	evidenceErr    error
	evidenceMu     sync.RWMutex
}

// Site is one protected virtual host.
type Site struct {
	Cfg       config.Site
	upstream  *url.URL
	basePath  string
	transport *http.Transport
	pool      *UpstreamPool     // multi-port, mixed HTTP/HTTPS load balancer pool
	ccm       *cc.Manager       // 站点级限速器（未启用时为 nil，回落到全局）
	rl        *cc.RateLimiter     // 17C.3/17B.14 站点级高级频率限制器
	wr        *waitingroom.Room   // 17C.2 站点级等候室
	replay    *replay.Guard       // 17C.4 站点级请求防重放
	cr        *customrules.Engine // 17C.8 站点级自定义规则引擎
	tamper     *Tamper             // 网页防篡改基线（未启用时为 nil）
	hotlink    *hotlinkPolicy
	apiShield  *apishield.Shield   // 站点级 API Shield
	botRisk    *bot.RiskEngine     // 站点级 Bot 风险评分与 ATO 防护
	compiledWL compiledIPSet       // 预编译站点 IP 白名单（0 分配）
}

// New builds the runtime from configuration.
func New(cfg *config.Config, engine *rules.Engine, log *audit.Logger) *Runtime {
	r := &Runtime{
		cfg:       cfg,
		engine:    engine,
		dyn:       dynamic.New(),
		log:       log,
		linkSecret: func() string {
			if strings.TrimSpace(cfg.Admin.Secret) != "" {
				return cfg.Admin.Secret
			}
			var b [32]byte
			_, _ = rand.Read(b[:])
			return hex.EncodeToString(b[:])
		}(),
		fusion:       fusion.NewCenter(fusion.Options{FeedbackDir: cfg.FeedbackDir}),
		penalties:    customrules.NewPenaltyTable(0),
		ipGroups:     ipgroups.New(cfg.IPGroups, cfg.ACLPolicy),
		siteAuth:     siteauth.NewManager([]byte(cfg.Admin.Secret)),
		acmeMgr:       acme.NewManager(dataDir(), nil),
		feedHub:       feedhub.NewHub(dataDir(), nil),
		analytics:     analytics.NewCollector([]byte(cfg.Admin.Secret)),
		policyIR:      policyir.NewStore(),
		cms:           cmsprofile.NewRegistry(),
		geo:           geoip.NewEngine(geoip.Policy{Action: "block", CountryBlock: append([]string(nil), cfg.ACL.CountryBlock...), CountryAllow: append([]string(nil), cfg.ACL.CountryAllow...), Enabled: len(cfg.ACL.CountryBlock) > 0 || len(cfg.ACL.CountryAllow) > 0}),
		spider:        bot.NewSpiderVerifier(bot.SpiderPolicy{Enabled: false, Action: "observe"}),
		tamperRestore: NewTamperRestoreStore(),
		baselineEng:   baseline.NewEngine(baseline.Config{Enabled: true, MinLearningSamples: 50, LengthDriftRatio: 4.0, RASPReverseBan: true, RASPAutoBanSec: 1800}),
		autoEvolve:    autoevolve.NewEngine(autoevolve.DefaultConfig()),
		zeroDay:       zeroday.NewShield(zeroday.DefaultConfig()),
		apiShield:     apishield.New(func() apishield.Config { if cfg.APIShield != nil { return *cfg.APIShield }; return apishield.Config{} }()),
		botRisk:       bot.NewRiskEngine(func() bot.RiskPolicy { if cfg.BotRisk != nil { return *cfg.BotRisk }; return bot.RiskPolicy{} }()),
		syslogSender: syslog.NewSender(func() config.SyslogConfig {
			if cfg.Syslog != nil {
				return *cfg.Syslog
			}
			return config.SyslogConfig{}
		}()),
	}
	if cfg.PolicyStateDir != "" {
		_ = r.fusion.EnablePolicyStore(cfg.PolicyStateDir)
	}
	r.initDecisionEvidence(cfg)
	r.initFusion()
	r.ccm = cc.New(buildCCConfig(cfg.CC, cfg.CC, cfg.Admin.Secret, false))
	r.snap.Store(buildRuntimeSnapshot(cfg, nil, nil, nil, nil))
	r.Reload(cfg)
	if !testing.Testing() {
		r.acmeMgr.StartAutoRenew()
		r.feedHub.Start()
	}
	return r
}

// Reload swaps configuration in place.
func (r *Runtime) Reload(cfg *config.Config) {
	if err := r.ReloadChecked(cfg); err != nil {
		fmt.Fprintf(os.Stderr, "[policy] configuration reload rejected: %v\n", err)
	}
}

// ReloadChecked commits all policy changes before publishing a configuration.
// A failed policy write leaves the previous live configuration in use.
func (r *Runtime) ReloadChecked(cfg *config.Config) error {
	r.reloadMu.Lock()
	defer r.reloadMu.Unlock()
	if err := config.ValidatePolicyState(cfg); err != nil {
		return err
	}
	if err := config.ValidateEvidence(cfg); err != nil {
		return err
	}
	if err := config.ValidateIdentity(cfg); err != nil {
		return err
	}
	if err := responsepage.Validate(cfg.ResponsePages); err != nil {
		return err
	}
	if err := config.ValidateRateLimit(cfg.RateLimit); err != nil {
		return err
	}
	if err := config.ValidateCustomRules(cfg.CustomRules); err != nil {
		return fmt.Errorf("custom_rules: %w", err)
	}
	if err := config.ValidateIPGroups(cfg.IPGroups); err != nil {
		return fmt.Errorf("ip_groups: %w", err)
	}
	if err := config.ValidateACLPolicy(cfg.ACLPolicy); err != nil {
		return fmt.Errorf("acl_policy: %w", err)
	}
	if err := config.ValidateSyslog(cfg.Syslog); err != nil {
		return fmt.Errorf("syslog: %w", err)
	}
	if err := config.ValidateDataRetention(cfg.DataRetention); err != nil {
		return fmt.Errorf("data_retention: %w", err)
	}
	for i, s := range cfg.Sites {
		prefix := fmt.Sprintf("sites[%d]", i)
		if err := config.ValidateWaitingRoom(s.WaitingRoom); err != nil {
			return fmt.Errorf("%s.waiting_room: %w", prefix, err)
		}
		if err := config.ValidateRateLimit(s.RateLimit); err != nil {
			return fmt.Errorf("%s.rate_limit: %w", prefix, err)
		}
		if err := config.ValidateReplayProtection(s.ReplayProtection); err != nil {
			return fmt.Errorf("%s.replay_protection: %w", prefix, err)
		}
		if err := config.ValidateCustomRules(s.CustomRules); err != nil {
			return fmt.Errorf("%s.custom_rules: %w", prefix, err)
		}
		if err := config.ValidateSiteAuth(s.SiteAuth); err != nil {
			return fmt.Errorf("%s.site_auth: %w", prefix, err)
		}
		if err := config.ValidateMaintenance(s.Maintenance); err != nil {
			return fmt.Errorf("%s.maintenance: %w", prefix, err)
		}
	}
	for _, s := range cfg.Sites {
		if s.ResponsePages != nil {
			if err := responsepage.Validate(*s.ResponsePages); err != nil {
				return err
			}
		}
		if err := config.ValidateTamperGlobs(s.TamperGlob); err != nil {
			return err
		}
		if err := config.ValidateHotlink(s.Hotlink); err != nil {
			return err
		}
	}
	r.mu.RLock()
	oldConfig := r.cfg
	oldDir := oldConfig.PolicyStateDir
	r.mu.RUnlock()
	if cfg.PolicyStateDir != oldDir {
		return fmt.Errorf("policy_state_dir is startup-only")
	}
	if cfg.Evidence != oldConfig.Evidence {
		return fmt.Errorf("evidence configuration is startup-only; restart required")
	}
	for _, oldSite := range oldConfig.Sites {
		for _, nextSite := range cfg.Sites {
			if oldSite.ID == nextSite.ID && effectiveTenant(oldSite.TenantID) != effectiveTenant(nextSite.TenantID) {
				return fmt.Errorf("site tenant transfer requires an explicit restart and history review")
			}
		}
	}
	if oldConfig.PolicySync.Enabled {
		for _, oldSite := range oldConfig.Sites {
			if oldSite.Fusion == nil || oldSite.Fusion.DecisionProfile != "normalized-v1" {
				continue
			}
			for _, nextSite := range cfg.Sites {
				if nextSite.ID == oldSite.ID && (nextSite.Fusion == nil || nextSite.Fusion.DecisionProfile != oldSite.Fusion.DecisionProfile) {
					return fmt.Errorf("remote normalized decision profile is startup-only; restart required")
				}
			}
		}
	}
	// Cluster listeners, trust roots, allowlists and publishers are constructed
	// at startup. Never claim a changed trust configuration became effective
	// while the old transport is still running.
	if !reflect.DeepEqual(cfg.Cluster, oldConfig.Cluster) {
		return fmt.Errorf("cluster configuration is startup-only; restart required")
	}
	updates := map[string]fusion.Policy{}
	siteIDs := make([]string, 0, len(cfg.Sites))
	for _, s := range cfg.Sites {
		siteIDs = append(siteIDs, s.ID)
		if s.Fusion != nil {
			updates[s.ID] = *s.Fusion
		}
	}
	oldPolicies := r.fusion.LocalPolicies()
	if err := r.fusion.ReplaceConfigPolicies(updates, siteIDs); err != nil {
		if !r.policyReady {
			return err
		}
		// A directory sync error can occur after an atomic rename. Compensate the
		// published snapshot with the old content at a higher revision as well.
		oldUpdates := map[string]fusion.Policy{}
		oldIDs := make([]string, 0, len(oldConfig.Sites))
		for _, s := range oldConfig.Sites {
			oldIDs = append(oldIDs, s.ID)
			if s.Fusion != nil {
				oldUpdates[s.ID] = *s.Fusion
			}
		}
		if restoreErr := r.fusion.ReplaceConfigPolicies(oldUpdates, oldIDs); restoreErr != nil {
			return fmt.Errorf("policy commit failed: %w; policy compensation failed: %v", err, restoreErr)
		}
		if restoreErr := r.fusion.ReplacePolicies(oldPolicies); restoreErr != nil {
			return fmt.Errorf("policy commit failed: %w; policy compensation failed: %v", err, restoreErr)
		}
		return err
	}
	r.reloadPrepared(cfg)
	r.policyReady = true
	return nil
}

func (r *Runtime) reloadPrepared(cfg *config.Config) {
	// Managers hold live ban/rate/waiting-room/replay state, so a reload reuses
	// existing instances instead of dropping live state on unrelated config saves.
	prev := map[string]*cc.Manager{}
	prevRL := map[string]*cc.RateLimiter{}
	prevWR := map[string]*waitingroom.Room{}
	prevReplay := map[string]*replay.Guard{}
	prevAPI := map[string]*apishield.Shield{}
	prevBot := map[string]*bot.RiskEngine{}
	r.mu.RLock()
	prevGlobalRL := r.globalRL
	oldSites := append([]*Site(nil), r.sites...)
	for _, s := range r.sites {
		if s.ccm != nil {
			prev[s.Cfg.ID] = s.ccm
		}
		if s.rl != nil {
			prevRL[s.Cfg.ID] = s.rl
		}
		if s.wr != nil {
			prevWR[s.Cfg.ID] = s.wr
		}
		if s.replay != nil {
			prevReplay[s.Cfg.ID] = s.replay
		}
		if s.apiShield != nil {
			prevAPI[s.Cfg.ID] = s.apiShield
		}
		if s.botRisk != nil {
			prevBot[s.Cfg.ID] = s.botRisk
		}
	}
	r.mu.RUnlock()

	trustd := parseTrusted(cfg.Server.TrustedProxies)
	var sites []*Site
	for i := range cfg.Sites {
		s := cfg.Sites[i]
		s.TamperGlob = append([]string(nil), s.TamperGlob...)
		s.Hotlink.PathGlobs = append([]string(nil), s.Hotlink.PathGlobs...)
		s.Hotlink.AllowedOrigins = append([]string(nil), s.Hotlink.AllowedOrigins...)
		s.Upstreams = append([]config.UpstreamTarget(nil), s.Upstreams...)
		pool := NewUpstreamPool(s)
		if pool.Len() == 0 {
			continue
		}
		u := pool.PrimaryURL()
		bp := strings.TrimSuffix(u.Path, "/")
		site := &Site{Cfg: s, upstream: u, basePath: bp, transport: pool.nodes[0].transport, pool: pool, hotlink: compileHotlink(s.Hotlink), compiledWL: compileIPSet(s.Whitelist)}
		if s.APIShield != nil {
			if as, ok := prevAPI[s.ID]; ok {
				as.UpdateConfig(*s.APIShield)
				site.apiShield = as
			} else {
				site.apiShield = apishield.New(*s.APIShield)
			}
		}
		if s.BotRisk != nil {
			if br, ok := prevBot[s.ID]; ok {
				br.SetPolicy(*s.BotRisk)
				site.botRisk = br
			} else {
				site.botRisk = bot.NewRiskEngine(*s.BotRisk)
			}
		}
		if s.CC.Enabled {
			ccCfg := buildCCConfig(s.CC, cfg.CC, cfg.Admin.Secret, s.Fusion != nil)
			if m, ok := prev[s.ID]; ok {
				m.SetConfig(ccCfg)
				site.ccm = m
			} else {
				site.ccm = cc.New(ccCfg)
			}
		}
		if s.RateLimit != nil {
			if rl, ok := prevRL[s.ID]; ok {
				rl.SetConfig(*s.RateLimit)
				site.rl = rl
			} else {
				site.rl = cc.NewRateLimiter(*s.RateLimit)
			}
		}
		if s.WaitingRoom != nil {
			if wr, ok := prevWR[s.ID]; ok {
				wr.UpdateConfig(*s.WaitingRoom, []byte(cfg.Admin.Secret))
				site.wr = wr
			} else {
				site.wr = waitingroom.New(s.ID, *s.WaitingRoom, []byte(cfg.Admin.Secret))
			}
		}
		if s.ReplayProtection != nil {
			if rp, ok := prevReplay[s.ID]; ok {
				rp.UpdateConfig(*s.ReplayProtection)
				site.replay = rp
			} else {
				site.replay = replay.New(s.ID, *s.ReplayProtection)
			}
		}
		if len(s.CustomRules) > 0 {
			if cr, err := customrules.New(s.CustomRules); err == nil {
				site.cr = cr
			}
		}
		if s.Tamper {
			id := s.ID
			if id == "" {
				id = s.Name // Same fallback as config defaults.
			}
			tf := filepath.Join(dataDir(), tamperFileName(id))
			if _, err := os.Stat(tf); os.IsNotExist(err) {
				legacy := filepath.Join(dataDir(), "tamper-"+safeFileName(s.Name)+".json")
				if _, err := os.Stat(legacy); err == nil {
					fmt.Fprintf(os.Stderr, "[tamper] 站点 %s 旧基线未自动信任，请人工核验后迁移 %s 到 %s\n", s.Name, legacy, tf)
				}
			}
			if tp, err := OpenTamper(tf); err != nil {
				fmt.Fprintf(os.Stderr, "[tamper] 站点 %s 基线载入失败: %v\n", s.Name, err)
			} else {
				site.tamper = tp
				if os.Getenv("FBIWAF_TAMPER_TRACE") != "" {
					fmt.Fprintf(os.Stderr, "[tamper] 站点 %s 已启用 基线=%s 条目=%d\n", s.Name, tf, tp.Len())
				}
			}
		}
		sites = append(sites, site)
	}
	var globalRL *cc.RateLimiter
	if cfg.RateLimit != nil {
		if prevGlobalRL != nil {
			prevGlobalRL.SetConfig(*cfg.RateLimit)
			globalRL = prevGlobalRL
		} else {
			globalRL = cc.NewRateLimiter(*cfg.RateLimit)
		}
	}
	var globalCR *customrules.Engine
	if len(cfg.CustomRules) > 0 {
		if cr, err := customrules.New(cfg.CustomRules); err == nil {
			globalCR = cr
		}
	}
	if r.ipGroups != nil {
		r.ipGroups.Reload(cfg.IPGroups, cfg.ACLPolicy)
	}
	if r.syslogSender != nil {
		if cfg.Syslog != nil {
			r.syslogSender.UpdateConfig(*cfg.Syslog)
		} else {
			r.syslogSender.UpdateConfig(config.SyslogConfig{})
		}
	}
	if r.apiShield != nil {
		if cfg.APIShield != nil {
			r.apiShield.UpdateConfig(*cfg.APIShield)
		} else {
			r.apiShield.UpdateConfig(apishield.Config{})
		}
	}
	if r.botRisk != nil {
		if cfg.BotRisk != nil {
			r.botRisk.SetPolicy(*cfg.BotRisk)
		} else {
			r.botRisk.SetPolicy(bot.RiskPolicy{})
		}
	}
	r.reloadSemanticModels(cfg)
	r.mu.Lock()
	r.cfg = cfg
	r.sites = sites
	r.trustd = trustd
	r.globalRL = globalRL
	r.globalCR = globalCR
	if strings.TrimSpace(cfg.Admin.Secret) != "" {
		r.linkSecret = cfg.Admin.Secret
	}
	r.snap.Store(buildRuntimeSnapshot(cfg, sites, trustd, globalRL, globalCR))
	r.mu.Unlock()
	// Close idle connections on superseded upstream pools to prevent FD leaks across hot reloads.
	for _, old := range oldSites {
		if old.pool != nil {
			old.pool.CloseIdleConnections()
		} else if old.transport != nil {
			old.transport.CloseIdleConnections()
		}
	}

	// The engine tunables live outside the site table; without this a console
	// change to paranoia/thresholds/semantic/disabled rules needed a restart.
	r.ccm.SetConfig(buildCCConfig(cfg.CC, cfg.CC, cfg.Admin.Secret, false))
	r.engine.SetOptions(rules.Options{
		Paranoia:          cfg.Rules.Paranoia,
		InboundThreshold:  cfg.Rules.InboundThreshold,
		OutboundThreshold: cfg.Rules.OutboundThreshold,
		Semantic:          cfg.Rules.Semantic,
	})
	r.engine.SetDisabled(cfg.Rules.Disabled)
	r.recompilePolicyIR(cfg, "runtime-reload")
}

// Engine exposes the rule engine.
func (r *Runtime) Engine() *rules.Engine { return r.engine }

func (r *Runtime) Fusion() *fusion.Center { return r.fusion }
func (r *Runtime) Close() {
	if r.fusion != nil {
		r.fusion.Close()
	}
	if r.evidenceStore != nil {
		_ = r.evidenceStore.Close()
	}
	if r.acmeMgr != nil {
		r.acmeMgr.Close()
	}
	if r.feedHub != nil {
		r.feedHub.Close()
	}
	if r.syslogSender != nil {
		r.syslogSender.Close()
	}
	for _, s := range r.Sites() {
		if s.pool != nil {
			s.pool.CloseIdleConnections()
		} else if s.transport != nil {
			s.transport.CloseIdleConnections()
		}
	}
}

// trustedPrefixes 返回当前可信代理网段（无锁原子快照）。
func (r *Runtime) trustedPrefixes() []netip.Prefix {
	if snap := r.snap.Load(); snap != nil {
		return snap.trustd
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.trustd
}

// parseTrusted 把配置里的 CIDR（也接受单个 IP）解析成前缀表，非法项丢弃并告警。
func parseTrusted(items []string) []netip.Prefix {
	var out []netip.Prefix
	for _, raw := range items {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			if p, err := netip.ParsePrefix(s); err == nil {
				out = append(out, p.Masked())
				continue
			}
		} else if a, err := netip.ParseAddr(s); err == nil {
			a = a.Unmap()
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
			continue
		}
		fmt.Fprintf(os.Stderr, "[trusted_proxies] 忽略非法项 %q\n", raw)
	}
	return out
}

// Log exposes the audit logger.
func (r *Runtime) Log() *audit.Logger { return r.log }

// CC exposes the rate limiter for the console.
func (r *Runtime) CC() *cc.Manager { return r.ccm }

// CCBans lists the active bans of the global rate limiter.
func (r *Runtime) CCBans() []cc.BanInfo { return r.ccm.ListBans() }

// Unban lifts a ban. It reports whether the address was banned.
func (r *Runtime) Unban(ip string) bool {
	a, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return false
	}
	return r.ccm.Unban(a)
}

// APIShieldStats returns API Shield telemetry and discovered/shadow API inventory.
func (r *Runtime) APIShieldStats(siteID string) apishield.Stats {
	if siteID != "" {
		if snap := r.snap.Load(); snap != nil {
			for _, s := range snap.sites {
				if s.Cfg.ID == siteID && s.apiShield != nil {
					return s.apiShield.Stats()
				}
			}
		}
	}
	if r.apiShield != nil {
		return r.apiShield.Stats()
	}
	return apishield.Stats{}
}

// BotRiskStats returns Bot Risk Scoring & ATO Credential Stuffing telemetry.
func (r *Runtime) BotRiskStats(siteID string) bot.RiskStats {
	if siteID != "" {
		if snap := r.snap.Load(); snap != nil {
			for _, s := range snap.sites {
				if s.Cfg.ID == siteID && s.botRisk != nil {
					return s.botRisk.Stats()
				}
			}
		}
	}
	if r.botRisk != nil {
		return r.botRisk.Stats()
	}
	return bot.RiskStats{}
}

// CCDetailedStats returns rich Anti-CC telemetry for global+sites ("") or a specific site.
func (r *Runtime) CCDetailedStats(siteID string) cc.CCStats {
	snap := r.snap.Load()
	if siteID != "" {
		if snap != nil {
			for _, s := range snap.sites {
				if s.Cfg.ID == siteID && s.ccm != nil {
					return s.ccm.DetailedStats()
				}
			}
		}
		if r.ccm != nil {
			return r.ccm.DetailedStats()
		}
		return cc.CCStats{}
	}
	var agg cc.CCStats
	if r.ccm != nil {
		agg = r.ccm.DetailedStats()
	}
	if snap != nil {
		for _, s := range snap.sites {
			if s.ccm == nil {
				continue
			}
			st := s.ccm.DetailedStats()
			agg.Limited += st.Limited
			agg.Banned += st.Banned
			agg.ChallengePassed += st.ChallengePassed
			agg.TrackedClients += st.TrackedClients
			agg.ActiveBans += st.ActiveBans
			agg.ActiveConns += st.ActiveConns
			agg.ConnRejected += st.ConnRejected
			agg.ErrorFloodBans += st.ErrorFloodBans
			agg.HotURILimited += st.HotURILimited
			agg.SubnetLimited += st.SubnetLimited
			agg.TicketReplayDenied += st.TicketReplayDenied
			agg.CurrentQPS += st.CurrentQPS
			if st.UnderAttack {
				agg.UnderAttack = true
			}
			if st.AutoUnderAttack {
				agg.AutoUnderAttack = true
			}
			if st.CurrentDifficulty > agg.CurrentDifficulty {
				agg.CurrentDifficulty = st.CurrentDifficulty
			}
		}
	}
	if agg.CurrentDifficulty == 0 {
		agg.CurrentDifficulty = cc.ChallengeDifficulty
	}
	return agg
}

// SetCCUnderAttack toggles real-time under-attack shield mode for global ("") or a site.
func (r *Runtime) SetCCUnderAttack(siteID string, on bool) bool {
	if siteID == "" || siteID == "global" {
		if r.ccm != nil {
			r.ccm.SetUnderAttack(on)
		}
		if snap := r.snap.Load(); snap != nil {
			for _, s := range snap.sites {
				if s.ccm != nil {
					s.ccm.SetUnderAttack(on)
				}
			}
		}
		return true
	}
	if snap := r.snap.Load(); snap != nil {
		for _, s := range snap.sites {
			if s.Cfg.ID == siteID {
				if s.ccm != nil {
					s.ccm.SetUnderAttack(on)
					return true
				}
				return false
			}
		}
	}
	return false
}

// Config returns the active configuration (lock-free).
func (r *Runtime) Config() *config.Config {
	if snap := r.snap.Load(); snap != nil {
		return snap.cfg
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.cfg
}

func (r *Runtime) effectiveLinkSecret() string {
	if cfg := r.Config(); cfg != nil && strings.TrimSpace(cfg.Admin.Secret) != "" {
		return cfg.Admin.Secret
	}
	return r.linkSecret
}

func siteStillMatchesDomain(s *Site, want string) bool {
	for _, d := range s.Cfg.Domains {
		if strings.EqualFold(strings.TrimSpace(d), want) {
			return true
		}
	}
	return false
}

func pickSiteScan(sites []*Site, h string) *Site {
	var wc *Site
	for _, s := range sites {
		for _, d := range s.Cfg.Domains {
			dl := strings.ToLower(strings.TrimSpace(d))
			if dl == h {
				return s
			}
			if strings.HasPrefix(dl, "*.") && strings.HasSuffix(h, dl[1:]) {
				wc = s
			}
		}
	}
	if wc != nil {
		return wc
	}
	for _, s := range sites {
		for _, d := range s.Cfg.Domains {
			if strings.TrimSpace(d) == "*" {
				return s
			}
		}
	}
	return nil
}

// PickSite resolves the virtual host for a request in O(1) without locks.
func (r *Runtime) PickSite(host string) *Site {
	h := host
	if i := strings.LastIndexByte(h, ':'); i > 0 && !strings.Contains(h[i:], "]") {
		h = h[:i]
	}
	// Fast lowercase check to avoid allocation when Host header is already lowercase.
	for i := 0; i < len(h); i++ {
		if h[i] >= 'A' && h[i] <= 'Z' {
			h = strings.ToLower(h)
			break
		}
	}
	snap := r.snap.Load()
	if snap == nil {
		// Fallback for unit tests that construct &Runtime{sites: ...} directly without New().
		r.mu.RLock()
		defer r.mu.RUnlock()
		return pickSiteScan(r.sites, h)
	}
	if s, ok := snap.exactSites[h]; ok && siteStillMatchesDomain(s, h) {
		return s
	}
	var wildcard *Site
	for i := range snap.wildcardSites {
		if strings.HasSuffix(h, snap.wildcardSites[i].suffix) {
			wildcard = snap.wildcardSites[i].site
		}
	}
	if wildcard != nil {
		return wildcard
	}
	if snap.fallbackSite != nil {
		if siteStillMatchesDomain(snap.fallbackSite, "*") {
			return snap.fallbackSite
		}
		// Whitebox test mutated Site.Cfg.Domains in place without Reload: rescan safely.
		return pickSiteScan(snap.sites, h)
	}
	return nil
}

// Sites returns the protected hosts.
func (r *Runtime) Sites() []*Site {
	if snap := r.snap.Load(); snap != nil {
		out := make([]*Site, len(snap.sites))
		copy(out, snap.sites)
		return out
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*Site, len(r.sites))
	copy(out, r.sites)
	return out
}

// ServeHTTP is the proxy entrypoint.
func (r *Runtime) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	traceID := tx.NewID()
	req.Header.Set("X-Trace-ID", traceID)
	w.Header().Set("X-Trace-ID", traceID)
	if r.draining.Load() {
		w.Header().Set("Retry-After", "1")
		w.Header().Set("Connection", "close")
		r.writeResponsePage(w, req, r.PickSite(req.Host), "error", http.StatusServiceUnavailable, traceID, "", "")
		return
	}
	r.inFlight.Add(1)
	defer r.inFlight.Add(-1)
	// Every early return (ACL, challenge, mirror, deny/drop, or read failure)
	// releases the payload without draining an unbounded remainder. Populate may
	// replace Body with a replay wrapper, so resolve it when the handler exits.
	defer func() {
		if req.Body != nil {
			_ = req.Body.Close()
		}
	}()
	start := time.Now()
	cfg := r.Config()
	// ACME HTTP-01 challenge endpoint (17.1) must bypass site lookup/ACL/CC/rules.
	if r.acmeMgr != nil && r.acmeMgr.ServeHTTP01(w, req) {
		return
	}
	s := r.PickSite(req.Host)
	if s == nil {
		r.writeResponsePage(w, req, nil, "error", http.StatusMisdirectedRequest, traceID, "", "")
		return
	}

	// challenge endpoint (stateless, IP bound)
	if req.URL.Path == "/.fbiwaf/challenge" {
		r.serveChallenge(w, req, s)
		return
	}
	if req.URL.Path == "/.fbiwaf/solve" {
		r.solveChallenge(w, req, s)
		return
	}
	if req.URL.Path == waitingroom.StatusPath {
		r.serveWaitingRoomStatus(w, req, s)
		return
	}
	if r.handleSiteAuthEndpoint(w, req, s) {
		return
	}
	if strings.HasPrefix(req.URL.Path, "/.fbiwaf/go/") {
		// Security: LinkCrypt redirect endpoint is disabled when LinkCrypt is off,
		// and requires a valid site-bound HMAC-SHA256 signature to prevent Open Redirect.
		if !s.Cfg.LinkCrypt {
			r.writeResponsePage(w, req, s, "error", http.StatusNotFound, traceID, "", "")
			return
		}
		raw := strings.TrimPrefix(req.URL.Path, "/.fbiwaf/go/")
		if target, ok := verifySignedLinkCryptTarget(raw, r.effectiveLinkSecret(), s.Cfg.ID); ok {
			http.Redirect(w, req, target, http.StatusFound)
			return
		}
		r.writeResponsePage(w, req, s, "error", http.StatusBadRequest, traceID, "", "")
		return
	}

	// Keep all rule phases and rule-based semantic options on the same view,
	// including while waiting for request bodies or upstream responses.
	// Stateless system endpoints above do not execute the detector.
	req = r.pinRules(req)
	t := tx.Acquire()
	defer tx.Release(t)
	t.ID = traceID
	req.Header.Set("X-Trace-ID", t.ID)
	w.Header().Set("X-Trace-ID", t.ID)
	limit := cfg.Rules.BodyLimit
	if limit <= 0 {
		limit = config.DefaultBodyLimit
	}
	if err := t.Populate(req, s.Cfg.ID, cfg.Server.ProxyIPHeader, r.trustedPrefixes(), limit); err != nil {
		r.writeResponsePage(w, req, s, "error", http.StatusBadRequest, traceID, "", "")
		return
	}
	if c := firstNonEmpty(req.Header.Get("CF-IPCountry"), req.Header.Get("X-Country-Code")); c != "" && tx.PeerTrusted(req, r.trustedPrefixes()) {
		t.SetTX("geo_country", strings.ToUpper(c))
	}

	ev := audit.Event{
		Kind: audit.KindRequest, LatencyAvailable: true,
		Time:     start,
		ID:       t.ID,
		Site:     s.Cfg.Name,
		ClientIP: t.RemoteIP.String(),
		Country:  t.GetTX("geo_country"),
		Method:   t.Method,
		URI:      t.RequestURI,
		Host:     t.Host,
		UA:       t.Header.Get("User-Agent"),
		Upstream: s.Cfg.Upstream,
	}
	finish := func(status int, action string) {
		ev.Status = status
		ev.Action = action
		ev.Score = t.Score
		// Any deny/drop without a rule id came from the accumulated score: mark
		// it explicitly so the audit trail never leaves rule_id=null to guesswork.
		markScoreOnlyFallback(t, action)
		ev.RuleID = t.RuleID
		ev.ScoreOnly = t.ScoreOnly
		ev.Msg = t.Msg
		for _, key := range []string{"fusion_diagnostics", "request_diagnostic", "response_diagnostic"} {
			if d := t.GetTX(key); d != "" {
				ev.Msg += " [" + d + "]"
			}
		}
		ev.Types = t.TypeList()
		ev.Findings = len(t.Finds)
		ev.Latency = time.Since(start).Milliseconds()
		if cfg.Audit.StoreBody && len(t.Body) > 0 {
			b := t.Body
			if len(b) > 2048 {
				b = b[:2048]
			}
			ev.ReqBody = string(b)
		}
		r.finishDecisionEvidence(t, &ev, status, action, time.Since(start))
		r.log.Write(ev)
		if r.baselineEng != nil {
			r.baselineEng.RecordTrace(t.ID, s.Cfg.ID, ev.ClientIP)
			if action == "pass" {
				r.baselineEng.Observe(baseline.Observation{
					SiteID:    s.Cfg.ID,
					Method:    t.Method,
					Route:     req.URL.Path,
					QueryLen:  len(req.URL.RawQuery),
					BodyLen:   len(t.Body),
					Timestamp: start,
				})
			}
		}
		if (action == "deny" || action == "drop") && !strings.HasPrefix(ev.RuleID, "autoevolve/") {
			payloadSnippet := req.URL.RawQuery
			if len(t.Body) > 0 && len(t.Body) <= 4096 {
				if payloadSnippet != "" {
					payloadSnippet += " "
				}
				payloadSnippet += string(t.Body)
			}
			atype := "generic_attack"
			if len(ev.Types) > 0 && ev.Types[0] != "" {
				atype = ev.Types[0]
			}
			if r.autoEvolve != nil {
				r.autoEvolve.IngestIncident(autoevolve.Incident{
					Kind:       "attack_observed",
					Source:     "gateway",
					SiteID:     s.Cfg.ID,
					ClientIP:   ev.ClientIP,
					Method:     t.Method,
					Path:       req.URL.Path,
					Query:      req.URL.RawQuery,
					UserAgent:  ev.UA,
					Payload:    payloadSnippet,
					AttackType: atype,
					TraceID:    t.ID,
					OccurredAt: start,
				})
			}
			if strings.TrimSpace(payloadSnippet) != "" && !strings.HasPrefix(ev.RuleID, "cc") {
				semantic.DefaultDailyLearner().RecordSample(semantic.DailySample{
					Payload:    payloadSnippet,
					Label:      1,
					AttackType: atype,
					Source:     "gateway",
					SiteID:     s.Cfg.ID,
					OccurredAt: start,
				})
			}
		}
		if r.analytics != nil {
			r.analytics.Record(analytics.Observation{
				Time:         start,
				SiteID:       s.Cfg.ID,
				ClientIP:     ev.ClientIP,
				SessionID:    cookieValue(req, "fbi_sid"),
				Method:       ev.Method,
				URI:          ev.URI,
				Host:         ev.Host,
				UA:           ev.UA,
				Status:       status,
				Action:       action,
				UpstreamResp: action == "pass",
				IsAttack:     (action == "deny" || action == "drop") && !strings.HasPrefix(ev.RuleID, "cc") && !strings.Contains(ev.Msg, "频率"),
			})
		}
		if r.syslogSender != nil && (action == "deny" || action == "drop" || action == "challenge" || action == "auth_required") {
			r.syslogSender.Emit(ev)
		}
		// 4xx/5xx error-flood & directory-scanner auto-ban tracker
		if s.Cfg.CC.Enabled && t.GetTX("whitelisted") != "1" && (action == "pass" || status == 404 || status == 403 || status >= 500) {
			ccMgr := s.ccm
			if ccMgr == nil {
				ccMgr = r.ccm
			}
			if ccMgr != nil {
				ccMgr.RecordStatus(t.RemoteIP, status)
			}
		}
	}

	// 17C.17 A06: HTTP auto-redirect to HTTPS when ForceHTTPS is enabled on the site.
	if s.Cfg.ForceHTTPS && req.TLS == nil && !strings.EqualFold(req.Header.Get("X-Forwarded-Proto"), "https") {
		target := "https://" + req.Host + req.URL.RequestURI()
		finish(http.StatusMovedPermanently, "redirect")
		http.Redirect(w, req, target, http.StatusMovedPermanently)
		return
	}
	// 17C.17 A05: Site-level redirect mode.
	if strings.EqualFold(s.Cfg.UpstreamType, "redirect") && strings.TrimSpace(s.Cfg.RedirectTarget) != "" {
		code := s.Cfg.RedirectCode
		if code != http.StatusMovedPermanently && code != http.StatusFound {
			code = http.StatusFound
		}
		finish(code, "redirect")
		http.Redirect(w, req, s.Cfg.RedirectTarget, code)
		return
	}

	mode := strings.ToLower(string(s.Cfg.Mode))
	if mode == "" {
		mode = strings.ToLower(string(cfg.Mode))
	}
	enforce := mode == "block" && !r.Config().Rules.AuditOnly
	if s.Cfg.RunMode == "mirror" {
		enforce = false
	}
	// 17A.6 TTL-bounded site maintenance mode (auto-expires when ExpiresAt passes).
	if mActive, mMode := maintenanceActive(s.Cfg.Maintenance, start); mActive {
		t.SetTX("maintenance_mode", mMode)
		if mMode == "bypass" {
			r.forward(w, req, s, t, false, finish, start)
			return
		}
		enforce = false
	}
	// Time-bounded read-only drill mode ("护网模式") — auto-expires after TTL.
	if IsHWReadOnlyActive(s.Cfg.Guards, start) {
		t.SetTX("hw_readonly_mode", "1")
		enforce = false
	}
	if s.Cfg.Fusion != nil {
		r.serveFusion(w, req, s, t, finish, start, enforce, mode)
		return
	}
	if mode == "off" {
		if s.Cfg.RunMode == "mirror" {
			w.WriteHeader(http.StatusNoContent)
			finish(http.StatusNoContent, "pass")
			return
		}
		r.forward(w, req, s, t, false, finish, start)
		return
	}

	// --- Step 3: No-Exec directory guard (cannot be bypassed by whitelist) ---
	if hit := CheckNoExecGuard(req, s.Cfg.Guards); hit != nil {
		t.AddFinding(tx.Finding{Phase: 1, RuleID: hit.RuleID, Type: "noexec", Severity: "CRITICAL", Score: 10, Message: hit.Reason, File: "site_guards"})
		t.RuleID = hit.RuleID
		t.Msg = hit.Reason
		t.Action = "deny"
		t.Status = hit.Status
		if enforce {
			finish(hit.Status, "deny")
			r.blockResponse(w, req, s, hit.Status, hit.Reason)
			return
		}
	}

	// --- 访问控制 ---------------------------------------------------
	if st, msg := r.accessControl(s, t); st != 0 {
		if enforce {
			finish(st, "deny")
			r.blockResponse(w, req, s, st, msg)
			return
		}
	}
	if t.GetTX("whitelisted") == "1" {
		if s.Cfg.RunMode == "mirror" {
			w.WriteHeader(http.StatusNoContent)
			finish(http.StatusNoContent, "pass")
			return
		}
		r.forward(w, req, s, t, false, finish, start)
		return
	}

	// --- 17C.10 IP 组与恶意 JA4 指纹情报 -----------------------------
	if handled, whitelisted := r.evaluateIPGroupsAndJA4(w, req, s, t, enforce, finish); handled {
		return
	} else if whitelisted {
		if s.Cfg.RunMode == "mirror" {
			w.WriteHeader(http.StatusNoContent)
			finish(http.StatusNoContent, "pass")
			return
		}
		r.forward(w, req, s, t, false, finish, start)
		return
	}

	// --- 第 8 章 权威开源情报与合并规则检测 ---------------------------
	if r.evaluateFeedHub(w, req, s, t, enforce, finish) {
		return
	}

	// --- 统一内化数据面防线：GeoIP/IDC · 假蜘蛛 rDNS · 26+ CMS 专项补丁 ---
	if r.evaluateUnifiedGuards(w, req, s, t, enforce, finish) {
		return
	}

	// --- 17C.8 自定义规则引擎 & 惩罚列表 -----------------------------
	if handled, whitelisted := r.evaluateCustomRules(w, req, s, t, enforce, finish); handled {
		return
	} else if whitelisted {
		if s.Cfg.RunMode == "mirror" {
			w.WriteHeader(http.StatusNoContent)
			finish(http.StatusNoContent, "pass")
			return
		}
		r.forward(w, req, s, t, false, finish, start)
		return
	}

	if s.hotlinkDenied(req) {
		hotlinkResult(t)
		if enforce {
			finish(http.StatusForbidden, "deny")
			r.blockResponse(w, req, s, http.StatusForbidden, "resource origin policy rejected request")
			return
		}
	}

	// --- Step 7: Per-site restriction tables & content keyword filters ---
	if hit := CheckStaticGuards(req, s.Cfg.Guards); hit != nil {
		t.AddFinding(tx.Finding{Phase: 1, RuleID: hit.RuleID, Type: "site_guard", Severity: "HIGH", Score: 8, Message: hit.Reason, File: "site_guards"})
		t.RuleID = hit.RuleID
		t.Msg = hit.Reason
		t.Action = "deny"
		t.Status = hit.Status
		if enforce {
			finish(hit.Status, "deny")
			r.blockResponse(w, req, s, hit.Status, hit.Reason)
			return
		}
	}

	// --- 17C.7 站点身份认证与统一 SSO --------------------------------
	if r.evaluateSiteAuth(w, req, s, t, enforce, finish) {
		return
	}

	// --- 17C.3 高级频率限制 / 单 URL CC --------------------------------
	if d := r.evaluateRateLimit(req, s, t); d.Action != cc.RateActionAllow {
		if r.applyRateLimitAction(w, req, s, t, d, enforce, finish) {
			return
		}
	}
	// --- 17C.4 请求防重放 ---------------------------------------------
	if rr := r.evaluateReplay(req, s, t); rr.Verdict != replay.VerdictBypass && rr.Verdict != replay.VerdictValid && rr.Verdict != replay.VerdictGraceAllowed {
		if enforce && rr.Action != "allow" && rr.Action != "observe" {
			t.Msg = "replay_protection: " + rr.Reason
			if rr.Action == "challenge" {
				r.serveChallengePage(w, req, t)
				finish(http.StatusTooManyRequests, "challenge")
				return
			}
			finish(http.StatusForbidden, "deny")
			r.blockResponse(w, req, s, http.StatusForbidden, "检测到重放请求，已拒绝")
			return
		}
	}

	// --- CC / 人机（64 分片自适应防 CC + Slowloris 并发限制 + 热点 URI + 子网聚合） ---
	if s.Cfg.CC.Enabled && enforce {
		mgr := s.ccm
		if mgr == nil {
			mgr = r.ccm
		}
		// 1. Slowloris / per-IP concurrent in-flight connection cap
		if !mgr.AcquireConn(t.RemoteIP) {
			finish(http.StatusTooManyRequests, "deny")
			r.blockResponse(w, req, s, http.StatusTooManyRequests, "单 IP 并发连接数超出安全上限")
			return
		}
		defer mgr.ReleaseConn(t.RemoteIP)

		// 2. Smart static asset bypass (never bypasses active bans)
		skipRate := mgr.StaticBypass() && cc.IsStaticPath(req.URL.Path) && !mgr.IsBanned(t.RemoteIP)
		if !skipRate {
			v := mgr.CheckClient(t.RemoteIP, req.UserAgent(), ccScope(s, req.Host), cookieValue(req, "fbiwaf_cc"), s.Cfg.CC.Challenge)
			if v == cc.Allow {
				// 3. Hot-URI / random-query cache-busting CC detector
				if uv := mgr.CheckURI(t.RemoteIP, req.URL.Path); uv != cc.Allow {
					v = uv
				}
			}
			switch v {
			case cc.Ban:
				if s.Cfg.CC.Challenge {
					r.serveChallengePage(w, req, t)
					finish(429, "challenge")
					return
				}
				finish(429, "deny")
				r.blockResponse(w, req, s, http.StatusTooManyRequests, "请求频率异常，已被临时封禁")
				return
			case cc.Limit:
				if s.Cfg.CC.Challenge {
					r.serveChallengePage(w, req, t)
					finish(429, "challenge")
					return
				}
				finish(429, "deny")
				r.blockResponse(w, req, s, http.StatusTooManyRequests, "请求频率超出限制")
				return
			}
		}
	}

	// --- 多信号 Bot 风险评分 (0-100) 与 ATO 账号撞库/密码喷洒防护 ---
	botEng := s.botRisk
	if botEng == nil {
		botEng = r.botRisk
	}
	if botEng != nil {
		ccMgr := s.ccm
		if ccMgr == nil {
			ccMgr = r.ccm
		}
		humanOK := ccMgr != nil && ccMgr.ValidClearance(t.RemoteIP, req.UserAgent(), ccScope(s, req.Host), cookieValue(req, "fbiwaf_cc"))
		if risk := botEng.EvaluateRisk(req, humanOK, t.GetTX("good_bot") == "1"); risk.Score > 0 {
			w.Header().Set("X-FBIWAF-Bot-Score", strconv.Itoa(risk.Score))
			t.SetTX("bot_risk_score", strconv.Itoa(risk.Score))
			if enforce && (risk.Action == "challenge" || risk.Action == "block") {
				t.RuleID = "bot/risk_score"
				t.Msg = fmt.Sprintf("Bot 风险评分过高 (%d/100): %s", risk.Score, strings.Join(risk.Reasons, ","))
				if risk.Action == "challenge" {
					r.serveChallengePage(w, req, t)
					finish(http.StatusTooManyRequests, "challenge")
					return
				}
				finish(http.StatusForbidden, "deny")
				r.blockResponse(w, req, s, http.StatusForbidden, "检测到自动化恶意脚本访问，已拦截")
				return
			}
		}
		if req.Method == http.MethodPost && botEng.IsLoginPath(req.URL.Path) {
			if acct := extractLoginAccount(t); acct != "" {
				if ato := botEng.CheckLoginAttempt(t.RemoteIP, acct, start); ato.Triggered {
					t.RuleID = "ato/" + ato.Kind
					t.Msg = ato.Reason
					if enforce && ato.Action == "challenge" {
						r.serveChallengePage(w, req, t)
						finish(http.StatusTooManyRequests, "challenge")
						return
					}
					if enforce && ato.Action == "block" {
						finish(http.StatusForbidden, "deny")
						r.blockResponse(w, req, s, http.StatusForbidden, ato.Reason)
						return
					}
				}
			}
		}
	}

	// --- API Shield（GraphQL 深度/别名/批量/内省 · JWT 验签防绕过 · JSON DoS · OpenAPI 影子接口） ---
	apiEng := s.apiShield
	if apiEng == nil {
		apiEng = r.apiShield
	}
	if apiEng != nil && apiEng.Enabled() {
		if f, shouldBlock := apiEng.Inspect(req, t.Body, start); f != nil {
			t.AddFinding(tx.Finding{
				Phase: 2, RuleID: f.RuleID, Type: f.Category, Severity: f.Severity,
				Score: 10, Message: f.Reason, File: "apishield",
			})
			t.RuleID = f.RuleID
			t.Msg = f.Reason
			if shouldBlock && enforce {
				finish(f.Status, "deny")
				r.blockResponse(w, req, s, f.Status, f.Reason)
				return
			}
		}
	}

	// --- 文件上传魔数 / 多态木马 / 双扩展名 / SVG XSS 深度检测 ---
	ugCfg := s.Cfg.UploadGuard
	if ugCfg == nil {
		ugCfg = cfg.UploadGuard
	}
	if ugCfg != nil && ugCfg.Enabled && len(t.Body) > 0 {
		if uf := InspectMultipartUploads(req.Header.Get("Content-Type"), t.Body); uf != nil {
			t.AddFinding(tx.Finding{
				Phase: 2, RuleID: uf.RuleID, Type: "upload_malware", Severity: "CRITICAL",
				Score: 10, Message: uf.Reason, Evidence: uf.Filename, File: "upload_guard",
			})
			t.RuleID = uf.RuleID
			t.Msg = uf.Reason
			if !ugCfg.ObserveOnly && enforce {
				finish(http.StatusForbidden, "deny")
				r.blockResponse(w, req, s, http.StatusForbidden, uf.Reason)
				return
			}
		}
	}

	// --- 规则引擎 ---------------------------------------------------
	// 协议层校验：请求走私（CL+TE/重复 CL）、CRLF/NUL 目标、超长 URI 等。
	for _, f := range semantic.CheckProtocol(req.Header, t.Method, t.RequestURI, t.Host) {
		t.AddFinding(tx.Finding{
			Phase: 1, RuleID: "protocol/" + f.Type, Type: f.Type,
			Severity: f.Severity, Score: f.Score, Message: f.Msg,
			Variable: f.Field, Evidence: f.Evidence,
			Tags: []string{"protocol"}, File: "semantic",
		})
		if f.Score >= 8 && t.Action == "" {
			t.Action = "deny"
			if t.Status == 0 {
				t.Status = http.StatusBadRequest
			}
		}
	}
	if evid, ok := semantic.SmugglingBody(len(req.TransferEncoding) > 0, t.Body); ok {
		t.AddFinding(tx.Finding{
			Phase: 1, RuleID: "protocol/smuggling-body", Type: "protocol",
			Severity: "CRITICAL", Score: 10,
			Message:  "请求体携带第二个 HTTP 请求行（请求走私）",
			Variable: "request_body", Evidence: evid,
			Tags: []string{"protocol", "smuggling"}, File: "semantic",
		})
		if t.Action == "" {
			t.Action = "deny"
			if t.Status == 0 {
				t.Status = http.StatusBadRequest
			}
		}
	}
	detector := r.requestRules(req)
	detector.Evaluate(t, 1)
	detector.Evaluate(t, 2)
	detector.EvaluateSemantic(t)
	r.evaluateSemanticModules17C9(req, s, t)
	if t.GetTX("waf_nonce") == "" {
		t.SetTX("waf_nonce", t.ID)
	}

	if t.Action == "deny" && enforce {
		finish(t.Status, "deny")
		r.blockResponse(w, req, s, t.Status, t.Msg)
		return
	}
	if t.Action == "drop" && enforce {
		finish(444, "drop")
		if hj, ok := w.(http.Hijacker); ok {
			if conn, _, err := hj.Hijack(); err == nil {
				_ = conn.Close()
				return
			}
		}
		w.WriteHeader(444)
		return
	}
	if t.Action == "allow" {
		// pass-through without further inspection
	}

	if mode == "off" {
		if isWebSocketUpgrade(req) {
			r.proxyWebSocket(w, req, s, t, false, finish)
			return
		}
		r.forward(w, req, s, t, false, finish, start)
		return
	}

	// WebSocket 安全隧道（已完成 Phase 1 WAF / ACL / CC / GeoIP 校验 + CSWSH Origin 防护）
	if isWebSocketUpgrade(req) {
		r.proxyWebSocket(w, req, s, t, enforce, finish)
		return
	}

	// 检查与拦截是两件事：monitor 模式必须照跑出站检查（只观测不拦），否则
	// 运营看到「出站 finding 恒为 0」会误判成「出站零误杀、可以放心切 block」，
	// 切过去的当天就被正常导出流量打穿。
	forwardInspect := enforce || mode == "monitor"
	if s.Cfg.RunMode == "mirror" {
		w.WriteHeader(http.StatusNoContent)
		finish(http.StatusNoContent, "observe")
		return
	}
	r.forward(w, req, s, t, forwardInspect, finish, start)
}

func (r *Runtime) accessControl(s *Site, t *tx.Transaction) (int, string) {
	ip := t.RemoteIP
	snap := r.snap.Load()
	if snap != nil && snap.cfg != nil {
		acl := &snap.cfg.ACL
		// Fast O(1) pre-compiled path when config slices were not mutated in place outside Reload().
		compiledOK := len(acl.IPWhitelist) == snap.acl.wlLen &&
			len(acl.IPBlacklist) == snap.acl.blLen &&
			len(acl.CountryBlock) == snap.acl.cbLen &&
			len(acl.CountryAllow) == snap.acl.caLen &&
			len(acl.MethodDeny) == snap.acl.mdLen &&
			len(acl.PathBlacklist) == snap.acl.pbLen &&
			len(acl.UABlacklist) == snap.acl.uaLen &&
			len(acl.Honeypots) == snap.acl.hpLen
		if compiledOK {
			if snap.acl.ipWhitelist.contains(ip) || s.compiledWL.contains(ip) {
				t.SetTX("whitelisted", "1")
				return 0, ""
			}
			if snap.acl.ipBlacklist.contains(ip) {
				t.RuleID = "acl/ip_blacklist"
				return http.StatusForbidden, "来源 IP 已被封禁"
			}
			if hp, hit := snap.acl.matchHoneypot(t.Path); hit {
				return r.triggerHoneypot(s, t, snap.cfg, hp)
			}
			country := strings.ToUpper(t.GetTX("geo_country"))
			if country != "" {
				if _, blocked := snap.acl.countryBlock[country]; blocked {
					return http.StatusForbidden, "来源国家/地区被限制访问"
				}
				if len(snap.acl.countryAllow) > 0 {
					if _, ok := snap.acl.countryAllow[country]; !ok {
						return http.StatusForbidden, "来源国家/地区不在允许清单"
					}
				}
			}
			if _, denied := snap.acl.methodDeny[strings.ToUpper(t.Method)]; denied {
				return http.StatusMethodNotAllowed, "请求方法被拒绝"
			}
			for _, p := range snap.acl.pathBlack {
				if strings.HasPrefix(t.Path, p) {
					return http.StatusForbidden, "路径被禁止访问"
				}
			}
			if len(snap.acl.uaBlackLower) > 0 {
				lua := strings.ToLower(t.Header.Get("User-Agent"))
				for _, b := range snap.acl.uaBlackLower {
					if strings.Contains(lua, b) {
						return http.StatusForbidden, "客户端标识被拒绝"
					}
				}
			}
			return 0, ""
		}
	}
	cfg := r.Config()
	if cfg == nil {
		return 0, ""
	}
	if containsIP(cfg.ACL.IPWhitelist, ip) || containsIP(s.Cfg.Whitelist, ip) {
		t.SetTX("whitelisted", "1")
		return 0, ""
	}
	if containsIP(cfg.ACL.IPBlacklist, ip) {
		return http.StatusForbidden, "来源 IP 已被封禁"
	}
	lp := strings.ToLower(t.Path)
	for _, rawHP := range cfg.ACL.Honeypots {
		hp := strings.ToLower(strings.TrimSpace(rawHP))
		if hp != "" && (lp == hp || strings.HasPrefix(lp, hp+"/")) {
			return r.triggerHoneypot(s, t, cfg, hp)
		}
	}
	country := strings.ToUpper(t.GetTX("geo_country"))
	if country != "" {
		for _, c := range cfg.ACL.CountryBlock {
			if strings.EqualFold(c, country) {
				return http.StatusForbidden, "来源国家/地区被限制访问"
			}
		}
		if len(cfg.ACL.CountryAllow) > 0 {
			ok := false
			for _, c := range cfg.ACL.CountryAllow {
				if strings.EqualFold(c, country) {
					ok = true
					break
				}
			}
			if !ok {
				return http.StatusForbidden, "来源国家/地区不在允许清单"
			}
		}
	}
	for _, m := range cfg.ACL.MethodDeny {
		if strings.EqualFold(m, t.Method) {
			return http.StatusMethodNotAllowed, "请求方法被拒绝"
		}
	}
	for _, p := range cfg.ACL.PathBlacklist {
		if p != "" && strings.HasPrefix(t.Path, p) {
			return http.StatusForbidden, "路径被禁止访问"
		}
	}
	ua := t.Header.Get("User-Agent")
	for _, b := range cfg.ACL.UABlacklist {
		if b != "" && strings.Contains(strings.ToLower(ua), strings.ToLower(b)) {
			return http.StatusForbidden, "客户端标识被拒绝"
		}
	}
	return 0, ""
}

func (r *Runtime) triggerHoneypot(s *Site, t *tx.Transaction, cfg *config.Config, hp string) (int, string) {
	t.RuleID = "acl/honeypot"
	t.AddFinding(tx.Finding{
		Phase: 1, RuleID: "acl/honeypot", Type: "honeypot", Severity: "CRITICAL",
		Score: 10, Message: "触发蜜罐陷阱路径并自动拉黑: " + hp, File: "acl",
	})
	banDur := time.Duration(cfg.CC.AutoBanSec) * time.Second
	if banDur <= 0 {
		banDur = 3600 * time.Second
	}
	if s.ccm != nil {
		s.ccm.Ban(t.RemoteIP, banDur)
	}
	if r.ccm != nil {
		r.ccm.Ban(t.RemoteIP, banDur)
	}
	return http.StatusForbidden, "触发蜜罐安全陷阱，来源 IP 已自动封禁"
}

func extractLoginAccount(t *tx.Transaction) string {
	for _, p := range t.Args.All {
		switch strings.ToLower(p.Name) {
		case "username", "user", "email", "account", "login", "mobile", "phone":
			if v := strings.TrimSpace(p.Value); v != "" {
				return v
			}
		}
	}
	return ""
}

func (r *Runtime) forward(w http.ResponseWriter, req *http.Request, s *Site, t *tx.Transaction, inspect bool, finish func(int, string), start time.Time) {
	// 17C.2.4 等候室在最终裁决（允许/观察放行）之后、上游转发之前执行
	if r.evaluateWaitingRoom(w, req, s, t, finish) {
		return
	}
	ip := t.RemoteIP.String()
	// 只有配置了可信代理头才沿用客户端带来的 XFF，否则丢弃（防 IP 伪造绕过 ACL/CC）
	prior := ""
	if strings.TrimSpace(r.Config().Server.ProxyIPHeader) != "" && tx.PeerTrusted(req, r.trustedPrefixes()) {
		prior = strings.TrimSpace(req.Header.Get("X-Forwarded-For"))
	}

	maxAttempts := 1
	if s.pool != nil && s.pool.Len() > 1 {
		// Retry up to 3 distinct upstream targets on dial/network errors ONLY when the request
		// is bodyless/idempotent OR the entire request body is faithfully buffered (never truncated).
		fullBodyBuffered := !t.BodyCut && req.ContentLength >= 0 && int64(len(t.Body)) == req.ContentLength
		isIdempotentNoBody := (req.Body == nil || req.ContentLength == 0) &&
			(req.Method == http.MethodGet || req.Method == http.MethodHead || req.Method == http.MethodOptions)
		if isIdempotentNoBody || fullBodyBuffered {
			maxAttempts = s.pool.Len()
			if maxAttempts > 3 {
				maxAttempts = 3
			}
		}
	}

	var (
		resp         *http.Response
		err          error
		selectedNode *upstreamNode
		tried        = make(map[int]bool, maxAttempts)
	)
	for attempt := 0; attempt < maxAttempts; attempt++ {
		var node *upstreamNode
		var nodeIdx int
		if s.pool != nil {
			node, nodeIdx = s.pool.Pick(ip, tried)
			if node == nil {
				break
			}
			tried[nodeIdx] = true
		}

		out := req.Clone(req.Context())
		if attempt > 0 && len(t.Body) > 0 {
			out.Body = io.NopCloser(bytes.NewReader(t.Body))
			out.ContentLength = int64(len(t.Body))
		}
		if node != nil {
			out.URL.Scheme = node.u.Scheme
			out.URL.Host = node.u.Host
			out.Host = s.pool.ResolveHost(node, req.Host)
			out.URL.Path = joinPath(node.basePath, req.URL.Path)
		} else {
			out.URL.Scheme = s.upstream.Scheme
			out.URL.Host = s.upstream.Host
			out.Host = s.upstream.Host
			out.URL.Path = joinPath(s.basePath, req.URL.Path)
		}
		out.RequestURI = ""
		if prior != "" {
			out.Header.Set("X-Forwarded-For", prior+", "+ip)
		} else {
			out.Header.Set("X-Forwarded-For", ip)
		}
		out.Header.Set("X-Real-IP", ip)
		out.Header.Set("X-FBIWAF-Client-IP", ip)
		out.Header.Del("X-FBIWAF-Observe-Only")
		if !r.enforces(s) {
			out.Header.Set("X-FBIWAF-Observe-Only", "true")
		}
		out.Header.Del("X-FBIWAF-Mirror")
		if s.Cfg.RunMode == "mirror" {
			out.Header.Set("X-FBIWAF-Mirror", "true")
		}
		out.Header.Set("X-Forwarded-Proto", t.Scheme)
		out.Header.Set("X-Forwarded-Host", req.Host)
		stripHopByHop(out.Header)
		out.Header.Set("X-Trace-ID", t.ID)
		if s.Cfg.OriginAuthSecret != "" {
			SignOriginRequest(out, s.Cfg.ID, s.Cfg.OriginAuthSecret, time.Now())
		}

		tr := s.transport
		if node != nil && node.transport != nil {
			tr = node.transport
		}
		reqStart := time.Now()
		if node != nil {
			node.activeConns.Add(1)
			node.totalRequests.Add(1)
		}
		resp, err = tr.RoundTrip(out)
		if err != nil {
			if node != nil {
				node.activeConns.Add(-1)
				node.markFailure(err, time.Now())
			}
			continue
		}
		if node != nil {
			node.markSuccess(time.Since(reqStart))
			selectedNode = node
		}
		break
	}
	if err != nil || resp == nil {
		finish(http.StatusBadGateway, "error")
		// 不把上游地址与内部错误回显给客户端（信息泄漏）
		fmt.Fprintf(os.Stderr, "[upstream] %s: %v\n", s.Cfg.Name, err)
		r.blockResponse(w, req, s, http.StatusBadGateway, "后端服务暂不可用")
		return
	}
	defer func() {
		resp.Body.Close()
		if selectedNode != nil {
			selectedNode.activeConns.Add(-1)
		}
	}()

	// HEAD and these statuses carry no response content. An empty transport
	// body is not an empty representation: HEAD/304 may describe a nonempty
	// resource, so neither scan/rewrite it nor derive its length from zero bytes.
	hasBody := req.Method != http.MethodHead && resp.StatusCode >= 200 &&
		resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusNotModified &&
		resp.StatusCode != http.StatusResetContent
	// Zero-copy direct streaming for SSE (AI streaming), gRPC, media, and binary archives:
	// avoids buffering 4 MiB in RAM and preserves real-time SSE Flush semantics.
	if hasBody && shouldStreamResponseDirectly(resp, s) {
		writeHeaders(w, resp.Header, s, r.Config())
		applyPageShieldHeaders(w, req, s, r.Config())
		w.Header().Set("X-Trace-ID", t.ID)
		w.Header().Set("X-FBI-WAF", "stream")
		if cl := resp.Header.Get("Content-Length"); cl != "" {
			w.Header().Set("Content-Length", cl)
		}
		w.WriteHeader(resp.StatusCode)
		bufp := copyBufPool.Get().(*[]byte)
		buf := *bufp
		isSSE := strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream")
		flusher, canFlush := w.(http.Flusher)
		if isSSE && canFlush {
			for {
				n, rerr := resp.Body.Read(buf)
				if n > 0 {
					if _, werr := w.Write(buf[:n]); werr != nil {
						break
					}
					flusher.Flush()
				}
				if rerr != nil {
					break
				}
			}
		} else {
			_, _ = io.CopyBuffer(w, resp.Body, buf)
		}
		copyBufPool.Put(bufp)
		finish(resp.StatusCode, "pass")
		return
	}

	const inspectCap = 4 << 20
	var body []byte
	if hasBody {
		body, err = io.ReadAll(io.LimitReader(resp.Body, inspectCap+1))
	}
	if err != nil {
		finish(http.StatusBadGateway, "error")
		r.blockResponse(w, req, s, http.StatusBadGateway, "读取后端响应失败")
		return
	}
	cut := len(body) > inspectCap
	if cut {
		t.SetTX("response_diagnostic", "response_body_limit_fail_open")
		if s.Cfg.Fusion != nil && t.GetTX("fusion_bypass") != "1" {
			r.fusion.RecordResponse(fusionResponseContext(req, s, t), nil, "response_body_limit_fail_open")
		}
		writeHeaders(w, resp.Header, s, r.Config())
		applyPageShieldHeaders(w, req, s, r.Config())
		w.Header().Set("X-Trace-ID", t.ID)
		w.WriteHeader(resp.StatusCode)
		if req.Method != http.MethodHead {
			bufp := copyBufPool.Get().(*[]byte)
			_, _ = io.CopyBuffer(w, io.MultiReader(bytes.NewReader(body), resp.Body), *bufp)
			copyBufPool.Put(bufp)
		}
		finish(resp.StatusCode, "pass")
		return
	}
	t.Resp = &tx.Response{
		Status:      resp.StatusCode,
		Header:      resp.Header.Clone(),
		ContentType: resp.Header.Get("Content-Type"),
		Body:        body,
		BodyCut:     cut,
	}

	// --- 网页防篡改 ---------------------------------------------------
	if hasBody && inspect && s.tamper != nil && config.TamperPathInScope(s.Cfg.TamperGlob, req.URL.Path) && (s.Cfg.Fusion == nil || r.fusion.Policy(s.Cfg.ID).EnableCMSHarden) && resp.StatusCode == http.StatusOK && !cut {
		ct := strings.ToLower(resp.Header.Get("Content-Type"))
		if strings.Contains(ct, "text/html") || strings.Contains(ct, "javascript") || strings.Contains(ct, "text/css") {
			compressed := resp.Header.Get("Content-Encoding") != "" && resp.Header.Get("Content-Encoding") != "identity"
			v := s.tamper.Check(req.URL.Path, body, compressed)
			if os.Getenv("FBIWAF_TAMPER_TRACE") != "" {
				fmt.Fprintf(os.Stderr, "[tamper] path=%s status=%d verdict=%v base=%d\n",
					req.URL.Path, resp.StatusCode, v, s.tamper.Len())
			}
			t.SetTX("tamper", v.String())
			if v == TamperModified && r.enforces(s) && t.GetTX("decision_profile") != "normalized-v1" {
				if r.tryTamperAutoRestore(w, resp, s, t, req.URL.Path, finish) {
					return
				}
				finish(http.StatusServiceUnavailable, "tamper")
				writeHeaders(w, resp.Header, s, r.Config())
				// The replacement is a new representation. Origin coding,
				// validators, ranges and cache metadata describe discarded bytes.
				for _, key := range []string{
					"Content-Length", "Content-Encoding", "ETag", "Last-Modified",
					"Content-MD5", "Digest", "Content-Digest", "Repr-Digest",
					"Content-Range", "Accept-Ranges", "Content-Location",
					"Content-Language", "Content-Disposition", "Expires", "Age", "Vary",
				} {
					w.Header().Del(key)
				}
				page := r.pageBody(s, "block", http.StatusServiceUnavailable, t.ID, "")
				pageHeaders(w.Header(), page, "tampered", t.ID, "")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write(page)
				return
			}
		}
	}

	// monitor 只管「拦不拦」，不管「看不看」：出站审计记 deny 还是 logonly，
	// 按本站点实际生效的模式来定（站点级优先，回落全局，与 ServeHTTP 口径一致）。
	enforceOut := strings.EqualFold(string(s.Cfg.Mode), "block")
	if s.Cfg.Mode == "" {
		enforceOut = strings.EqualFold(string(r.Config().Mode), "block")
	}
	if s.Cfg.RunMode == "mirror" || r.Config().Rules.AuditOnly {
		enforceOut = false
	}
	if s.Cfg.Fusion != nil {
		enforceOut = enforceOut && !r.fusion.Policy(s.Cfg.ID).ObserveOnly
	}

	if hasBody && inspect && r.zeroDay != nil {
		if zv := r.zeroDay.EvaluateOutbound(body); zv.Blocked || zv.Observed {
			f := zv.Findings[0]
			t.RuleID = f.RuleID
			t.Msg = f.Reason
			if zv.Blocked && enforceOut {
				if r.zeroDay.Config().AutoFeedEvolution && r.autoEvolve != nil {
					r.autoEvolve.IngestIncident(autoevolve.Incident{
						Kind: "response_leak", Source: "zeroday_egress", SiteID: s.Cfg.ID,
						ClientIP: t.RemoteIP.String(), Path: req.URL.Path, Payload: f.Evidence, AttackType: "zeroday_egress", TraceID: t.ID,
					})
				}
				finish(http.StatusBadGateway, "deny")
				r.blockResponse(w, req, s, http.StatusBadGateway, "响应触发 0day 后利用出站熔断")
				return
			}
		}
	}

	if hasBody && inspect && r.autoEvolve != nil {
		if rm := r.autoEvolve.MatchResponse(s.Cfg.ID, body); rm.Matched {
			t.RuleID = "autoevolve/response_dlp/" + rm.ArtifactID
			t.Msg = rm.Reason
			if enforceOut {
				finish(http.StatusBadGateway, "deny")
				r.blockResponse(w, req, s, http.StatusBadGateway, "响应内容触发自学习外泄拦截")
				return
			}
		}
	}

	if inspect && s.Cfg.Fusion != nil && hasBody {
		body = r.fusionResponse(req, s, t, body)
	} else if inspect && s.Cfg.Fusion == nil {
		// Header rules remain meaningful for responses without content; body
		// rules and semantic scanning require an actual response body.
		detector := r.requestRules(req)
		detector.Evaluate(t, 3)
		if hasBody {
			detector.Evaluate(t, 4)
			detector.EvaluateResponseSemantic(t)
		}
		if t.Action == "deny" {
			blockStatus := t.Status
			if blockStatus < 400 {
				blockStatus = http.StatusForbidden
			}
			// 响应侧拦截以前另起一条事件，UA/上游/国家全丢，取证时看不出
			// 是谁被拦。这里按入站事件同样的字段拼全。
			// monitor 下照跑检查、照写审计，只把动作降成 logonly：monitor 的
			// 契约是「打分不拦」，不是「不看」。
			action, msgPrefix := "deny", "响应内容被拦截: "
			if !enforceOut {
				action, msgPrefix = "logonly", "响应内容本会拦截（monitor 未拦）: "
			}
			if enforceOut {
				r.log.Write(audit.Event{
					Kind: audit.KindRequest, LatencyAvailable: true,
					Time: start, ID: t.ID, Site: s.Cfg.Name, ClientIP: t.RemoteIP.String(),
					Country: t.GetTX("geo_country"), Method: t.Method, URI: t.RequestURI,
					Host: t.Host, Status: blockStatus, Action: action, Score: t.Score,
					RuleID: t.RuleID, ScoreOnly: t.ScoreOnly, Msg: msgPrefix + t.Msg, Types: t.TypeList(),
					UA: t.Header.Get("User-Agent"), Upstream: s.Cfg.Upstream,
					Latency: time.Since(start).Milliseconds(), Findings: len(t.Finds), RawBlock: true,
				})
			}
			if enforceOut {
				writeHeaders(w, resp.Header, s, r.Config())
				r.blockResponse(w, req, s, t.Status, t.Msg)
				return
			}
		}
	}

	finalBody := body
	if hasBody && s.Cfg.Dynamic && t.GetTX("decision_profile") != "normalized-v1" && strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/html") && !cut {
		if nb, changed := r.dyn.Protect(body, t.ID); changed {
			finalBody = nb
			w.Header().Set("X-FBI-WAF-Dynamic", "1")
		}
	}
	// security headers
	if hasBody && s.Cfg.LinkCrypt && t.GetTX("decision_profile") != "normalized-v1" && strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/html") && !cut && len(finalBody) > 0 {
		if rb := rewriteBodyLinks(string(finalBody), r.effectiveLinkSecret(), s.Cfg.ID); rb != string(finalBody) {
			finalBody = []byte(rb)
			w.Header().Set("X-FBI-WAF-LinkCrypt", "1")
		}
	}
	// Step 16: Response-body PII redaction & sensitive word replacement
	if hasBody && !cut && s.Cfg.Guards != nil && resp.Header.Get("Content-Encoding") == "" {
		if nb, changed := FilterAndRedactResponse(finalBody, resp.Header.Get("Content-Type"), s.Cfg.Guards); changed {
			finalBody = nb
		}
	}
	// Page Shield: Magecart / unauthorized third-party external <script src> monitor
	if hasBody && !cut && strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/html") {
		if unauth, blockScript := inspectPageShieldScripts(finalBody, s, r.Config(), req.Host); len(unauth) > 0 {
			t.AddFinding(tx.Finding{
				Phase: 4, RuleID: "pageshield/unauthorized_script", Type: "magecart", Severity: "HIGH",
				Score: 8, Message: "检测到未授权外部脚本域（Magecart 供应链风险）: " + strings.Join(unauth, ","), File: "pageshield",
			})
			t.RuleID = "pageshield/unauthorized_script"
			t.Msg = "检测到未授权外部脚本注入: " + strings.Join(unauth, ",")
			if blockScript && enforceOut {
				finish(http.StatusBadGateway, "deny")
				r.blockResponse(w, req, s, http.StatusBadGateway, t.Msg)
				return
			}
		}
	}
	writeHeaders(w, resp.Header, s, r.Config())
	applyPageShieldHeaders(w, req, s, r.Config())
	finalBody = r.injectReplayNonce(w, req, s, resp.Header, finalBody, hasBody, cut)
	if !bytes.Equal(finalBody, t.Resp.Body) {
		w.Header().Del("ETag")
		w.Header().Del("Content-MD5")
		w.Header().Del("Digest")
	}
	if hasBody && strings.ToLower(resp.Header.Get("Content-Type")) == "" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
	}
	if hasBody {
		w.Header().Set("Content-Length", strconv.Itoa(len(finalBody)))
	} else if resp.StatusCode == http.StatusResetContent {
		w.Header().Set("Content-Length", "0")
	} else if resp.StatusCode >= 200 && resp.StatusCode != http.StatusNoContent {
		// Preserve only a valid upstream representation length for HEAD/304.
		if lengths := resp.Header.Values("Content-Length"); len(lengths) == 1 {
			length := lengths[0]
			if _, err := strconv.ParseUint(length, 10, 63); err == nil && length != "" && length[0] >= '0' && length[0] <= '9' {
				w.Header().Set("Content-Length", length)
			}
		}
	}
	// 放行时也要说清当前是观察还是拦截模式，否则 block 模式下的 200
	// 会被读成「monitor 生效」。
	if t.Score > 0 {
		label := "monitor"
		if enforceOut {
			label = "pass"
		}
		w.Header().Set("X-FBI-WAF", fmt.Sprintf("%s;score=%d", label, t.Score))
	} else {
		w.Header().Set("X-FBI-WAF", "pass")
	}
	w.WriteHeader(resp.StatusCode)
	if hasBody {
		_, _ = w.Write(finalBody)
	}
	finish(resp.StatusCode, "pass")
}

func writeHeaders(w http.ResponseWriter, src http.Header, s *Site, cfg *config.Config) {
	for k, vs := range src {
		lk := strings.ToLower(k)
		if lk == "content-length" || lk == "transfer-encoding" || lk == "connection" {
			continue
		}
		if lk == "x-trace-id" {
			continue
		}
		if lk == "server" || lk == "x-powered-by" {
			continue
		}
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	if s.Cfg.SSL.CertFile != "" || cfg.Server.HTTPSListen != "" {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "SAMEORIGIN")
	w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
}

func stripHopByHop(h http.Header) {
	for _, k := range []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"} {
		h.Del(k)
	}
}

func joinPath(base, p string) string {
	if base == "" {
		return p
	}
	if p == "" || p == "/" {
		return base
	}
	return strings.TrimSuffix(base, "/") + p
}

func cookieValue(r *http.Request, name string) string {
	c, err := r.Cookie(name)
	if err != nil {
		return ""
	}
	return c.Value
}

// markScoreOnlyFallback marks a deny/drop that carries no rule id, i.e. one the
// accumulated anomaly score produced. Outbound semantic hits reach this path
// without an engine-level mark, so the site layer is the last chance to make the
// attribution explicit instead of leaving rule_id empty for the reader to guess.
func markScoreOnlyFallback(t *tx.Transaction, action string) {
	if (action == "deny" || action == "drop" || action == "blocked") && t.RuleID == "" {
		t.RuleID = audit.ScoreOnlyRuleID
		t.ScoreOnly = true
	}
}
