package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	_ "net/http/pprof"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"fbiwaf/internal/admin"
	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
	"fbiwaf/internal/pwcrypto"
	"fbiwaf/internal/responsepage"
	"fbiwaf/internal/rules"
	"fbiwaf/internal/semantic"
	"fbiwaf/internal/site"
	"fbiwaf/internal/subscribe"
	"fbiwaf/internal/tx"
	"fbiwaf/internal/update"
)

// Server hardening constants. The management plane uses them verbatim; the
// data plane allows the config to tune read/idle/header limits inside a safe
// range because slow uploads and big cookies are legitimate there.
const (
	readHeaderTimeout = 10 * time.Second
	defaultReadTO     = 30 * time.Second
	writeTimeout      = 60 * time.Second
	defaultIdleTO     = 90 * time.Second
	adminMaxHeader    = 32 << 10
	minMaxHeader      = 8 << 10
	maxMaxHeader      = 1 << 20
	shutdownTimeout   = 15 * time.Second
	maxRuleFileBytes  = 8 << 20
	maxLogField       = 512
)

// 构建标识：由 -ldflags "-X main.BuildSHA=<源码树摘要> -X main.BuildTime=<构建时间>" 注入。
// 未注入时保留 dev/unknown，这样随手编出来的二进制不会冒充正式产物。
// tools/build-release.sh 的 v2 标识取目标实际使用的模块源码/嵌入资源及
// go.mod/go.sum 清单摘要前12位；完整摘要、工具链和依赖记录见输出旁的.build.json。
var (
	BuildSHA  = "dev"
	BuildTime = "unknown"
)

func main() {
	cfgPath := flag.String("config", "config.json", "配置文件路径")
	check := flag.Bool("check", false, "只校验配置与规则后退出")
	showVer := flag.Bool("version", false, "打印版本")
	genSecret := flag.Bool("gensecret", false, "生成随机 admin.secret 后退出")
	hashPass := flag.String("hashpass", "", "生成 admin.password 的军工级 Argon2id+Pepper+AES-256-GCM 加密凭据后退出")
	initCfg := flag.Bool("init", false, "写入配置模板后退出")
	initPlan := flag.Bool("init-plan", false, "写入新方案观察模式配置模板后退出（不覆盖旧配置）")
	resetPwd := flag.Bool("reset-password", false, "重置管理员控制台密码（配合 -config，可选 -new-user / -new-password）")
	newUser := flag.String("new-user", "", "配合 -reset-password 使用：同时修改管理员用户名")
	newPass := flag.String("new-password", "", "配合 -reset-password 使用：指定新密码（留空则自动生成 16 位强随机密码）")
	cost := flag.Int("cost", 12, "加密强度档位（默认 12=军工级 64MiB Argon2id）")
	flag.Parse()

	// Initialize isolated 256-bit Master Key for military-grade password storage
	// before any password hashing, reset, config check, or server boot.
	vaultDataDir := strings.TrimSpace(os.Getenv("FBIWAF_DATA_DIR"))
	if vaultDataDir == "" {
		cfgDir := filepath.Dir(*cfgPath)
		if cfgDir != "" && cfgDir != "." {
			vaultDataDir = filepath.Join(cfgDir, "data")
		} else {
			vaultDataDir = "data"
		}
	}
	if !*showVer && !*genSecret && !*initCfg && !*initPlan {
		var vaultErr error
		if *check {
			vaultErr = pwcrypto.InitReadOnly(vaultDataDir)
		} else {
			vaultErr = pwcrypto.Init(vaultDataDir)
		}
		if vaultErr != nil {
			fail("初始化军工级密码保险箱密钥失败: %v", vaultErr)
		}
	}

	switch {
	case *showVer:
		// 三段定式：version=<conf.Version> build=<BuildSHA> time=<BuildTime>
		// 只读 -ldflags 注入的变量，不做任何运行期计算（见 #34 GATE_LDFLAGS_ONLY）。
		fmt.Printf("version=%s build=%s time=%s\n", config.Version, BuildSHA, BuildTime)
		return
	case *genSecret:
		s, err := config.GenerateSecret()
		if err != nil {
			fail("生成密钥失败: %v", err)
		}
		fmt.Println(s)
		return
	case *hashPass != "":
		h, err := admin.HashPassword(*hashPass, *cost)
		if err != nil {
			fail("生成密码哈希失败: %v", err)
		}
		fmt.Println(h)
		return
	case *resetPwd:
		u, p, err := resetAdminPassword(*cfgPath, *newUser, *newPass, *cost)
		if err != nil {
			fail("重置管理员密码失败: %v", err)
		}
		fmt.Printf("管理员凭据已重置并写入 %s\n", *cfgPath)
		fmt.Printf("管理员账号: %s\n", u)
		fmt.Printf("新登录密码: %s\n", p)
		return
	case *initCfg || *initPlan:
		if _, err := os.Stat(*cfgPath); err == nil {
			fail("配置 %s 已存在，未覆盖", *cfgPath)
		}
		writer := config.WriteDefault
		if *initPlan {
			writer = config.WritePlanDefault
		}
		if err := writer(*cfgPath); err != nil {
			fail("写入配置模板失败: %v", err)
		}
		fmt.Printf("已写入配置模板 %s，请填写 admin.password(bcrypt) 与 admin.secret\n", *cfgPath)
		return
	}

	if os.Getenv("FBIWAF_PPROF") == "1" {
		startPprof()
	}
	tuneRuntimeForHost()

	// --- 配置加载 + 启动安全门 -----------------------------------------
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if werr := config.WriteDefault(*cfgPath); werr != nil {
				fail("配置 %s 不存在，写入模板也失败: %v", *cfgPath, werr)
			}
			fail("配置 %s 不存在，已写入模板；请先设置 admin.password（fbiwaf -hashpass '<密码>'）与 admin.secret（fbiwaf -gensecret）", *cfgPath)
		}
		// 解析/校验失败绝不回写默认配置：那会把一个拼写错误升级成默认口令。
		fail("配置无效，拒绝启动: %v", err)
	}
	if err := startupGate(cfg); err != nil {
		fail("%v", err)
	}
	if !admin.IsSecurePasswordHash(strings.TrimSpace(cfg.Admin.Password)) {
		log.Printf("[admin] 警告：admin.password 为明文（admin.allow_plain 已开启），请尽快执行 fbiwaf -hashpass 替换为军工级加密凭据")
	}

	// --- 规则引擎 ------------------------------------------------------
	engine := rules.New(rules.Options{
		Paranoia:                 cfg.Rules.Paranoia,
		InboundThreshold:         cfg.Rules.InboundThreshold,
		OutboundThreshold:        cfg.Rules.OutboundThreshold,
		Semantic:                 cfg.Rules.Semantic,
		SemanticMinScore:         4,
		OutboundSemanticMinScore: cfg.Rules.OutboundSemanticMinScore,
	})
	st, err := loadRules(engine, cfg)
	if err != nil {
		fail("规则集无效，拒绝启动: %v", err)
	}
	if *check {
		if len(st.Errors) > 0 {
			for _, e := range st.Errors {
				fmt.Fprintln(os.Stderr, "规则解析错误:", e)
			}
			os.Exit(2)
		}
		fmt.Printf("FBI-WAF %s 配置与规则校验通过：%d 条规则（%d 条带字面量预过滤器），%d 个站点\n",
			config.Version, st.Rules, st.Gated, len(cfg.Sites))
		return
	}

	alog, err := audit.New(cfg.Audit.Dir, cfg.Audit.RetainDays, cfg.Audit.MaxEvents, cfg.Audit.StoreBody)
	if err != nil {
		fail("审计初始化失败: %v", err)
	}
	// 按大小轮转 + 后台 gzip + 落盘限速 + 目录硬上限：默认 256MB/文件、
	// 5000 条/秒、10GB 目录上限，任何一项都能单独把盘写满的风险掐掉。
	alog.SetRotation(cfg.Audit.MaxMB, cfg.Audit.Compress)
	alog.SetRateLimit(cfg.Audit.MaxEventsPerSec)
	alog.SetDirCapMB(cfg.Audit.MaxTotalMB)
	log.Printf("[audit] dir=%s max_mb=%d compress=%v rate=%d/s dir_cap=%dMB retain=%dd",
		cfg.Audit.Dir, cfg.Audit.MaxMB, cfg.Audit.Compress, cfg.Audit.MaxEventsPerSec,
		cfg.Audit.MaxTotalMB, cfg.Audit.RetainDays)

	runtime := site.New(cfg, engine, alog)
	if cfg.Evidence.Path != "" && !runtime.EvidenceAvailable() {
		runtime.Close()
		fail("裁决证据存储初始化失败，拒绝启动")
	}
	if err := runtime.Fusion().PolicyStateError(); err != nil {
		runtime.Close()
		fail("控制器策略状态初始化失败: %v", err)
	}
	stopResources := startResourceManager(runtime, alog)
	defer stopResources()

	// 智能语义分析 · AI 每日仅学当日样本后台调度器
	dailyDataDir := strings.TrimSpace(os.Getenv("FBIWAF_DATA_DIR"))
	if dailyDataDir == "" {
		dailyDataDir = filepath.Dir(*cfgPath)
	}
	// Load persisted synced corpus BEFORE restoring daily learner so model startup sees full corpus.
	dailySyncer := semantic.DefaultCorpusSyncer()
	dailySyncer.SetPersistDir(dailyDataDir)
	dailyLearner := semantic.DefaultDailyLearner()
	dailyLearner.SetPersistDir(dailyDataDir)
	dailyCtx, dailyCancel := context.WithCancel(context.Background())
	defer dailyCancel()
	dailySyncer.StartDailySyncScheduler(dailyCtx)
	dailyLearner.StartDailyScheduler(dailyCtx)
	dcfg := dailyLearner.Config()
	scfg := dailySyncer.Config()
	log.Printf("[semantic-smart] 智能语义分析引擎已就绪 (全球语料 %s 共 %d 条标本, 每日 %02d:%02d 自动同步全球标本库 -> %02d:%02d 自动仅学当日样本)",
		semantic.GlobalCorpusVersion, len(semantic.GlobalSemanticCorpus()), scfg.SyncHour, scfg.SyncMinute, dcfg.DailyHour, dcfg.DailyMinute)
	stopGRPC, nodeRegistry, err := startGRPCServer(cfg, runtime, alog, filepath.Dir(*cfgPath))
	if err != nil {
		fail("gRPC 初始化失败: %v", err)
	}
	defer stopGRPC()

	// --- 管理面 -------------------------------------------------------
	// 订阅更新器：只有配置里打开 subscribe 且至少有一个启用的源时才构造。
	// 默认后台只暂存候选；显式应用或 auto_apply=true 时才落地并热加载规则。
	srv := admin.New(runtime, cfg, *cfgPath)
	if nodeRegistry != nil {
		srv.SetNodeRegistry(nodeRegistry)
	}
	updater, pollEvery := buildUpdater(cfg, *cfgPath, engine, runtime.Config)
	srv.SetUpdater(updater)
	stopPoller, _ := startPoller(updater, pollEvery)
	adminTLS, err := buildAdminTLSConfig(cfg.Admin, filepath.Dir(*cfgPath))
	if err != nil {
		fail("管理面 TLS 初始化失败: %v", err)
	}
	adminHandler := srv.Handler()
	adminSrv := &http.Server{
		Addr:              admin.ListenAddr(config.EffectiveAdminListen(cfg)),
		Handler:           recoverTo500(adminHandler, alog),
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       defaultReadTO,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       defaultIdleTO,
		MaxHeaderBytes:    adminMaxHeader,
		TLSConfig:         adminTLS,
	}
	go func() {
		log.Printf("[admin] 控制台监听 %s", adminSrv.Addr)
		var err error
		if adminTLS != nil {
			err = adminSrv.ListenAndServeTLS("", "")
		} else {
			err = adminSrv.ListenAndServe()
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("[admin] 退出: %v", err)
		}
	}()

	// --- 数据面（支持多端口 HTTP 与 HTTPS 共存监听，逗号分隔如 ":80,:8080" 与 ":443,:8443"） ---
	var (
		servers []*http.Server
		certs   *certStore
	)
	for _, rawAddr := range strings.Split(cfg.Server.HTTPListen, ",") {
		addr := strings.TrimSpace(rawAddr)
		if addr == "" {
			continue
		}
		srv := newDataServer(addr, recoverTo500(runtime, alog), cfg, nil)
		servers = append(servers, srv)
		go func(s *http.Server) {
			log.Printf("[http] 监听 %s（高性能套接字）", s.Addr)
			ln, err := listenFast("tcp", s.Addr)
			if err != nil {
				log.Printf("[http] %s 监听失败: %v", s.Addr, err)
				return
			}
			if err := s.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("[http] %s 退出: %v", s.Addr, err)
			}
		}(srv)
	}
	httpsAddrs := make([]string, 0, 2)
	for _, rawAddr := range strings.Split(cfg.Server.HTTPSListen, ",") {
		if addr := strings.TrimSpace(rawAddr); addr != "" {
			httpsAddrs = append(httpsAddrs, addr)
		}
	}
	if len(httpsAddrs) > 0 {
		tlsCfg, err := buildTLSConfig(cfg, filepath.Dir(*cfgPath))
		if err != nil {
			fail("TLS 初始化失败: %v", err)
		}
		certs = &certStore{}
		certs.set(tlsCfg)
		for _, addr := range httpsAddrs {
			httpsSrv := newDataServer(addr, recoverTo500(runtime, alog), cfg, &tls.Config{
				MinVersion:         tls.VersionTLS12,
				GetConfigForClient: certs.get,
			})
			servers = append(servers, httpsSrv)
			go func(s *http.Server) {
				log.Printf("[https] 监听 %s（TLS ≥1.2，高性能套接字，与 HTTP 共存）", s.Addr)
				ln, err := listenFast("tcp", s.Addr)
				if err != nil {
					log.Printf("[https] %s 监听失败: %v", s.Addr, err)
					return
				}
				if err := s.ServeTLS(ln, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
					log.Printf("[https] %s 退出: %v", s.Addr, err)
				}
			}(httpsSrv)
		}
	}

	// --- 信号：SIGHUP 热重载，SIGINT/SIGTERM 优雅退出 -------------------
	sigCh := make(chan os.Signal, 4)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	for sig := range sigCh {
		if sig == syscall.SIGHUP {
			reload(cfgPath, runtime, engine, certs)
			continue
		}
		log.Printf("收到 %s，开始优雅退出（上限 %s）…", sig, shutdownTimeout)
		stopPoller()
		stopGRPC()
		shutdown(adminSrv, servers, alog)
		srv.Close()
		if closer, ok := any(runtime).(interface{ Close() }); ok {
			closer.Close()
		}
		log.Printf("已退出")
		return
	}
}

// fail prints a fatal reason and exits with status 2 (configuration error).
func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "FBI-WAF 拒绝启动: "+format+"\n", args...)
	os.Exit(2)
}

// startupGate is the last line before the sockets open. It refuses shipped
// default credentials, placeholder secrets and overly expensive bcrypt costs.
func startupGate(cfg *config.Config) error {
	if err := config.Validate(cfg); err != nil {
		return err
	}
	return admin.CheckCredentials(cfg.Admin)
}

// buildUpdater wires internal/update into the running process: the live rule
// directory is the update target and OnApplied re-reads it into the engine, so
// an applied subscription takes effect without a restart.
//
// It also reports the polling period for the background poller: the smallest
// interval_sec among the enabled sources, because a source that wants a fresh
// copy every five minutes cannot wait for the slowest mirror. Zero means
// polling stays off.
func buildUpdater(cfg *config.Config, cfgPath string, engine *rules.Engine, current ...func() *config.Config) (*update.Updater, time.Duration) {
	if !cfg.Subscribe.Enabled {
		log.Printf("[update] subscribe.enabled 为假，在线更新关闭")
		return nil, 0
	}
	sources := make([]update.Source, 0, len(cfg.Subscribe.Sources))
	pollEvery := time.Duration(0)
	for _, src := range cfg.Subscribe.Sources {
		if !src.Enabled || src.URL == "" {
			continue
		}
		var pub ed25519.PublicKey
		if k := strings.TrimSpace(src.PublicKey); k != "" {
			p, err := subscribe.ParsePublicKey([]byte(k))
			if err != nil {
				// A broken key must not disable the other mirrors, but it must
				// be loud: silently trusting an unsigned channel would be worse.
				log.Printf("[update] 订阅源 %s 的公钥无效，跳过该源: %v", src.Name, err)
				continue
			}
			pub = p
		}
		sources = append(sources, update.Source{Name: src.Name, URL: src.URL, PublicKey: pub})
		if src.IntervalSec > 0 {
			d := time.Duration(src.IntervalSec) * time.Second
			if pollEvery == 0 || d < pollEvery {
				pollEvery = d
			}
		}
	}
	if len(sources) == 0 {
		log.Printf("[update] subscribe.enabled 为真但没有可用的订阅源，跳过")
		return nil, 0
	}
	manifest := sources[0].URL
	root := cfg.Subscribe.Dir
	if root == "" {
		root = filepath.Join(filepath.Dir(cfgPath), "update")
	}
	rulesDir := ""
	if len(cfg.Rules.Files) > 0 {
		rulesDir = filepath.Dir(cfg.Rules.Files[0])
	}
	if rulesDir == "" {
		log.Printf("[update] 没有配置 rules.files，订阅内容无处落地，跳过")
		return nil, 0
	}
	opts := update.Options{
		Root:        root,
		RulesDir:    rulesDir,
		Manifest:    manifest,
		Sources:     sources,
		AutoApply:   cfg.Subscribe.AutoApply,
		Retries:     2,
		Backoff:     time.Second,
		MaxVersions: 5,
		Logf:        func(f string, a ...any) { log.Printf("[update] "+f, a...) },
		ValidateCandidate: func(ctx context.Context, snapshot update.CandidateSnapshot) error {
			active := cfg
			if len(current) > 0 && current[0] != nil {
				active = current[0]()
			}
			return validateUpdateCandidate(ctx, active, rulesDir, snapshot)
		},
		OnApplied: func(res update.Result) error {
			active := cfg
			if len(current) > 0 && current[0] != nil {
				active = current[0]()
			}
			if active == nil {
				return fmt.Errorf("规则热加载失败：当前配置不可用，保留旧规则")
			}
			st, err := loadRules(engine, active)
			if err != nil {
				return fmt.Errorf("规则热加载失败，保留旧规则: %w", err)
			}
			log.Printf("[update] 已应用 %s，规则 %d 条", res.Version, st.Rules)
			return nil
		},
	}
	u, err := update.New(opts)
	if err != nil {
		log.Printf("[update] 更新器构造失败: %v", err)
		return nil, 0
	}
	log.Printf("[update] 订阅更新器已启用: 源=%d 首个=%s rules_dir=%s root=%s 轮询间隔=%s",
		len(sources), manifest, rulesDir, root, pollEvery)
	return u, pollEvery
}

// startPoller launches the background subscription poller and returns a stop
// function plus a channel closed once the goroutine is gone. The stop function
// cancels the context and waits (bounded) for the loop to return, so a signal
// never leaves a goroutine mid-download after main has exited the servers.
func startPoller(u *update.Updater, every time.Duration) (stop func(), done <-chan struct{}) {
	if u == nil || every <= 0 {
		closed := make(chan struct{})
		close(closed)
		return func() {}, closed
	}
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		// Run logs its own start/stop lines and never panics out: a feed
		// outage must not take the WAF down.
		if err := u.Run(ctx, every); err != nil && !errors.Is(err, context.Canceled) {
			log.Printf("[update] 轮询退出: %v", err)
		}
	}()
	stop = func() {
		cancel()
		select {
		case <-stopped:
		case <-time.After(5 * time.Second):
			log.Printf("[update] 轮询在 5 秒内未退出，继续关停服务")
		}
	}
	return stop, stopped
}

// reload re-reads the configuration on SIGHUP. Any failure keeps the previous
// configuration live: a typo must not take the WAF down.
func reload(path *string, runtime *site.Runtime, engine *rules.Engine, certs *certStore) {
	log.Printf("[reload] 收到 SIGHUP，重新读取 %s", *path)
	data, err := os.ReadFile(*path)
	if err != nil {
		log.Printf("[reload] 配置读取失败，保留旧配置: %v", err)
		return
	}
	// Decode does not publish config.Get() before rule/policy validation.
	cfg, err := config.Decode(data)
	if err != nil {
		log.Printf("[reload] 配置无效，保留旧配置: %v", err)
		return
	}
	if err := startupGate(cfg); err != nil {
		log.Printf("[reload] 配置未通过安全门，保留旧配置: %v", err)
		return
	}
	candidate, err := prepareRules(cfg)
	if err != nil {
		log.Printf("[reload] 规则无效，保留旧配置和规则: %v", err)
		return
	}
	if err := runtime.ReloadChecked(cfg); err != nil {
		log.Printf("[reload] 策略提交失败，保留旧配置: %v", err)
		return
	}
	engine.SetOptions(rules.Options{
		Paranoia:                 cfg.Rules.Paranoia,
		InboundThreshold:         cfg.Rules.InboundThreshold,
		OutboundThreshold:        cfg.Rules.OutboundThreshold,
		Semantic:                 cfg.Rules.Semantic,
		SemanticMinScore:         4,
		OutboundSemanticMinScore: cfg.Rules.OutboundSemanticMinScore,
	})
	engine.Replace(candidate)
	if certs != nil && cfg.Server.HTTPSListen != "" {
		if tlsCfg, err := buildTLSConfig(cfg, filepath.Dir(*path)); err != nil {
			log.Printf("[reload] TLS 证书重建失败，沿用旧证书: %v", err)
		} else {
			certs.set(tlsCfg)
		}
	}
	log.Printf("[reload] 配置已生效：%d 个站点，%d 条规则", len(cfg.Sites), engine.Stats().Rules)
}

// shutdown drains both planes with one deadline and closes the audit logger so
// buffered events reach disk.
func shutdown(adminSrv *http.Server, servers []*http.Server, alog *audit.Logger) {
	ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	var wg sync.WaitGroup
	if adminSrv != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := adminSrv.Shutdown(ctx); err != nil {
				log.Printf("[admin] 关闭超时: %v", err)
			}
		}()
	}
	for _, s := range servers {
		s := s
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.Shutdown(ctx); err != nil {
				log.Printf("[http] 关闭超时 %s: %v", s.Addr, err)
			}
		}()
	}
	wg.Wait()
	if alog != nil {
		if err := alog.Close(); err != nil {
			log.Printf("[audit] 关闭失败: %v", err)
		}
	}
}

// newDataServer builds a hardened listener. Read/idle/header limits honor the
// config inside a safe range; the write deadline is fixed because the proxy
// must never hold a connection open forever.
func newDataServer(addr string, h http.Handler, cfg *config.Config, tlsCfg *tls.Config) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       clampDuration(cfg.Server.ReadTimeout, 5, 300, defaultReadTO),
		WriteTimeout:      writeTimeout,
		IdleTimeout:       clampDuration(cfg.Server.IdleTimeout, 10, 900, defaultIdleTO),
		MaxHeaderBytes:    clampInt(cfg.Server.MaxHeaderBytes, minMaxHeader, maxMaxHeader, adminMaxHeader),
	}
}

func clampDuration(sec, lo, hi int, def time.Duration) time.Duration {
	if sec <= 0 {
		return def
	}
	if sec < lo {
		sec = lo
	}
	if sec > hi {
		sec = hi
	}
	return time.Duration(sec) * time.Second
}

func clampInt(v, lo, hi, def int) int {
	if v <= 0 {
		return def
	}
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// recoverTo500 renders a public error page only before the response is committed.
// A panic after commitment must abort the stream, never append a second response.
func recoverTo500(next http.Handler, alog *audit.Logger) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		state := &panicResponseWriter{ResponseWriter: w}
		defer func() {
			if rec := recover(); rec != nil {
				// ReverseProxy and other streaming handlers use this sentinel to
				// request an immediate abort without panic logging or a replacement.
				if rec == http.ErrAbortHandler {
					panic(rec)
				}
				log.Printf("[panic] %s %s: %v", sanitizeLog(r.Method), sanitizeLog(r.URL.Path), rec)
				log.Printf("[panic] stack: %s", stackTrace())
				if alog != nil {
					alog.Write(audit.Event{
						Time:     time.Now(),
						ID:       tx.NewID(),
						Site:     "internal",
						ClientIP: remoteHost(r),
						Method:   sanitizeLog(r.Method),
						URI:      sanitizeLog(r.RequestURI),
						Host:     sanitizeLog(r.Host),
						Status:   http.StatusInternalServerError,
						Action:   "error",
						RuleID:   "internal/panic",
						Msg:      "panic 已恢复",
						UA:       sanitizeLog(r.UserAgent()),
					})
				}
				if state.committed {
					panic(http.ErrAbortHandler)
				}
				if pages, ok := next.(interface {
					ServeErrorPage(http.ResponseWriter, *http.Request, int)
				}); ok {
					pages.ServeErrorPage(state, r, http.StatusInternalServerError)
					return
				}
				traceID := tx.NewID()
				body, _ := responsepage.Render(responsepage.Config{}, nil, "error", http.StatusInternalServerError, traceID, "")
				// Discard any pending representation, redirect, cookie or CORS
				// metadata left by the failed handler before installing the page.
				for key := range state.Header() {
					state.Header().Del(key)
				}
				state.Header().Set("Content-Type", "text/html; charset=utf-8")
				state.Header().Set("Content-Length", strconv.Itoa(len(body)))
				state.Header().Set("Cache-Control", "no-store")
				state.Header().Set("X-Content-Type-Options", "nosniff")
				state.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'none'; style-src 'unsafe-inline'; img-src data: https: http:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'")
				state.Header().Set("Referrer-Policy", "no-referrer")
				state.Header().Set("X-FBI-WAF", "error")
				state.Header().Set("X-Trace-ID", traceID)
				state.WriteHeader(http.StatusInternalServerError)
				if r.Method != http.MethodHead {
					_, _ = state.Write(body)
				}
			}
		}()
		next.ServeHTTP(wrapPanicResponseWriter(state), r)
	})
}

type panicResponseWriter struct {
	http.ResponseWriter
	committed bool
}

func (w *panicResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *panicResponseWriter) WriteHeader(status int) {
	if (status >= 200 && status <= 999) || status == http.StatusSwitchingProtocols {
		w.committed = true
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *panicResponseWriter) Write(body []byte) (int, error) {
	w.committed = true
	return w.ResponseWriter.Write(body)
}

// FlushError also intercepts ResponseController.Flush instead of letting Unwrap
// bypass commitment tracking. Other controller operations still reach the writer.
func (w *panicResponseWriter) FlushError() error {
	wasCommitted := w.committed
	w.committed = true
	err := http.NewResponseController(w.ResponseWriter).Flush()
	if errors.Is(err, http.ErrNotSupported) {
		w.committed = wasCommitted
	}
	return err
}

type panicFlusher struct{ w *panicResponseWriter }

func (f panicFlusher) Flush() { _ = f.w.FlushError() }

type panicHijacker struct{ w *panicResponseWriter }

func (h panicHijacker) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := h.w.ResponseWriter.(http.Hijacker).Hijack()
	if err == nil {
		h.w.committed = true
	}
	return conn, rw, err
}

type panicPusher struct{ w *panicResponseWriter }

func (p panicPusher) Push(target string, opts *http.PushOptions) error {
	return p.w.ResponseWriter.(http.Pusher).Push(target, opts)
}

type panicReaderFrom struct{ w *panicResponseWriter }

func (r panicReaderFrom) ReadFrom(src io.Reader) (int64, error) {
	// Route copies through Write so a reader panic after a partial copy cannot
	// cause an error page to be appended. Do not commit on an empty source.
	return io.Copy(struct{ io.Writer }{r.w}, src)
}

// Preserve the exact optional interfaces exposed by net/http (HTTP/1, HTTP/2,
// TLS and test writers differ). Advertising Hijacker on HTTP/2 would change
// handler capability checks, while hiding Flusher would break streaming.
func wrapPanicResponseWriter(w *panicResponseWriter) http.ResponseWriter {
	mask := 0
	if _, ok := w.ResponseWriter.(http.Flusher); ok {
		mask |= 1
	}
	if _, ok := w.ResponseWriter.(http.Hijacker); ok {
		mask |= 2
	}
	if _, ok := w.ResponseWriter.(http.Pusher); ok {
		mask |= 4
	}
	if _, ok := w.ResponseWriter.(io.ReaderFrom); ok {
		mask |= 8
	}
	f, h, p, r := panicFlusher{w}, panicHijacker{w}, panicPusher{w}, panicReaderFrom{w}
	switch mask {
	case 1:
		return struct {
			*panicResponseWriter
			http.Flusher
		}{w, f}
	case 2:
		return struct {
			*panicResponseWriter
			http.Hijacker
		}{w, h}
	case 3:
		return struct {
			*panicResponseWriter
			http.Flusher
			http.Hijacker
		}{w, f, h}
	case 4:
		return struct {
			*panicResponseWriter
			http.Pusher
		}{w, p}
	case 5:
		return struct {
			*panicResponseWriter
			http.Flusher
			http.Pusher
		}{w, f, p}
	case 6:
		return struct {
			*panicResponseWriter
			http.Hijacker
			http.Pusher
		}{w, h, p}
	case 7:
		return struct {
			*panicResponseWriter
			http.Flusher
			http.Hijacker
			http.Pusher
		}{w, f, h, p}
	case 8:
		return struct {
			*panicResponseWriter
			io.ReaderFrom
		}{w, r}
	case 9:
		return struct {
			*panicResponseWriter
			http.Flusher
			io.ReaderFrom
		}{w, f, r}
	case 10:
		return struct {
			*panicResponseWriter
			http.Hijacker
			io.ReaderFrom
		}{w, h, r}
	case 11:
		return struct {
			*panicResponseWriter
			http.Flusher
			http.Hijacker
			io.ReaderFrom
		}{w, f, h, r}
	case 12:
		return struct {
			*panicResponseWriter
			http.Pusher
			io.ReaderFrom
		}{w, p, r}
	case 13:
		return struct {
			*panicResponseWriter
			http.Flusher
			http.Pusher
			io.ReaderFrom
		}{w, f, p, r}
	case 14:
		return struct {
			*panicResponseWriter
			http.Hijacker
			http.Pusher
			io.ReaderFrom
		}{w, h, p, r}
	case 15:
		return struct {
			*panicResponseWriter
			http.Flusher
			http.Hijacker
			http.Pusher
			io.ReaderFrom
		}{w, f, h, p, r}
	default:
		return w
	}
}

// stackTrace renders the current stack for the process log only; it is never
// part of an HTTP response.
func stackTrace() string { return string(debug.Stack()) }

func remoteHost(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return sanitizeLog(r.RemoteAddr)
}

// sanitizeLog strips control characters so request data cannot forge log lines.
func sanitizeLog(s string) string {
	if s == "" {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	n := 0
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			r = ' '
		}
		b.WriteRune(r)
		if n++; n >= maxLogField {
			break
		}
	}
	return b.String()
}

// certStore swaps the whole TLS configuration on reload without restarting the
// listener.
type certStore struct {
	mu   sync.RWMutex
	conf *tls.Config
}

func (c *certStore) get(*tls.ClientHelloInfo) (*tls.Config, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.conf == nil {
		return nil, errors.New("TLS 配置未就绪")
	}
	return c.conf, nil
}

func (c *certStore) set(conf *tls.Config) {
	c.mu.Lock()
	c.conf = conf
	c.mu.Unlock()
}

// buildTLSConfig loads per-site certificates for SNI and installs a persisted
// self-signed RSA-3072 fallback so the listener always starts.
func buildTLSConfig(cfg *config.Config, baseDir string) (*tls.Config, error) {
	certs := map[string]*tls.Certificate{}
	var fallback *tls.Certificate
	for _, s := range cfg.Sites {
		if s.SSL.CertFile == "" || s.SSL.KeyFile == "" {
			continue
		}
		c, err := tls.LoadX509KeyPair(s.SSL.CertFile, s.SSL.KeyFile)
		if err != nil {
			log.Printf("[https] 站点 %s 证书加载失败: %v", s.Name, err)
			continue
		}
		certs[strings.ToLower(s.Name)] = &c
		if fallback == nil {
			fallback = &c
		}
		for _, d := range s.Domains {
			certs[strings.ToLower(d)] = &c
		}
	}
	if fallback == nil {
		cn := defaultCN(cfg)
		certFile, keyFile, err := ensureSelfSigned(filepath.Join(baseDir, "certs"), cn)
		if err != nil {
			return nil, err
		}
		c, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, err
		}
		fallback = &c
		log.Printf("[https] 使用自签证书 %s（CN=%s）", certFile, cn)
	}
	return &tls.Config{
		MinVersion:    tls.VersionTLS12,
		Renegotiation: tls.RenegotiateNever,
		NextProtos:    []string{"h2", "http/1.1"},
		// TLS 1.2 only: no RC4, no 3DES, no CBC mode.
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		},
		CurvePreferences: []tls.CurveID{
			tls.X25519, tls.CurveP256, tls.CurveP384,
		},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			host := strings.ToLower(strings.TrimSpace(hello.ServerName))
			if host != "" {
				if c, ok := certs[host]; ok {
					return c, nil
				}
				for name, c := range certs {
					if strings.HasPrefix(name, "*.") && strings.HasSuffix(host, name[1:]) {
						return c, nil
					}
				}
			}
			return fallback, nil
		},
	}, nil
}

// defaultCN picks the certificate CN from the first protected domain.
func defaultCN(cfg *config.Config) string {
	for _, s := range cfg.Sites {
		if len(s.Domains) > 0 && s.Domains[0] != "" {
			return sanitizeCN(s.Domains[0])
		}
		if s.Name != "" {
			return sanitizeCN(s.Name)
		}
	}
	return "fbiwaf.local"
}

func sanitizeCN(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x21 || r == 0x7f || r == '/' || r == '\\' || r == ':' {
			return -1
		}
		return r
	}, s)
	if len(s) > 64 {
		s = s[:64]
	}
	s = strings.Trim(s, ".-")
	if s == "" {
		return "fbiwaf.local"
	}
	return s
}

// ensureSelfSigned creates a long-lived RSA-3072/SHA-256 self-signed keypair
// once, with 0700 on the directory and 0600 on the key. Files are written to a
// temporary name and renamed into place so a crash cannot leave a truncated
// pair behind.
func ensureSelfSigned(dir, cn string) (certFile, keyFile string, err error) {
	certFile = filepath.Join(dir, "self-signed.crt")
	keyFile = filepath.Join(dir, "self-signed.key")
	if fileExists(certFile) && fileExists(keyFile) {
		return certFile, keyFile, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return "", "", err
	}
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return "", "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return "", "", err
	}
	dns := []string{cn}
	if cn != "localhost" {
		dns = append(dns, "localhost")
	}
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"FBI-WAF"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		SignatureAlgorithm:    x509.SHA256WithRSA,
		DNSNames:              dns,
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return "", "", err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	if err := writeAtomic(keyFile, keyPEM, 0o600); err != nil {
		return "", "", err
	}
	if err := writeAtomic(certFile, certPEM, 0o644); err != nil {
		return "", "", err
	}
	log.Printf("[https] 已生成自签证书：%s（私钥 0600，目录 0700）", certFile)
	return certFile, keyFile, nil
}

func writeAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := func(err error) error {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Chmod(perm); err != nil {
		return cleanup(err)
	}
	if _, err := f.Write(data); err != nil {
		return cleanup(err)
	}
	if err := f.Sync(); err != nil {
		return cleanup(err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular()
}

// startPprof keeps the diagnostic endpoints on loopback and behind
// FBIWAF_PPROF=1, with the same timeouts as the other listeners.
func startPprof() {
	srv := &http.Server{
		Addr:              "127.0.0.1:6060",
		Handler:           http.DefaultServeMux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    8 << 10,
	}
	go func() {
		log.Printf("[pprof] 监听 127.0.0.1:6060")
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("[pprof] 退出: %v", err)
		}
	}()
}
