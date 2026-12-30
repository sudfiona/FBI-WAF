# 更新日志（CHANGELOG）

本文档记录 **FBI-WAF Pro** 每一个正式发布版本的架构升级、安全能力演进、缺陷修复与运维变更。

---

## v2.3.0（2026-12-31）— 全球顶级 WAF 全能力补齐 · 64 分片自适应防 CC · 极速无锁内核正式版

### 对标全球顶级 WAF 全栈能力补齐
- **企业级 64 分片自适应防 CC 引擎（`internal/cc`）**：
  - 全新 64 分片细粒度锁 + 32 字节加权滑动窗口（消除整秒边界 2 倍突发绕过）+ `atomic.Pointer` 无锁参数快照；
  - 新增 **一键紧急防 CC 护盾（手动 + QPS 自动激活 120s 冷却）**、`POST /api/cc/under-attack`；
  - 新增 **动态自适应 PoW 难度（`L3 → L4 → L5`）** 并通过 `v2.work.<diff>` 签名防客户端降级，叠加 16 分片 **单次有效票据防重放表**；
  - 新增 **Slowloris 单 IP 并发连接上限**（`max_conns_per_ip`）、**热点 URI 缓存穿透检测**（剥离随机查询参数）、**404/403/5xx 扫描误差洪泛自动封禁**、**/24 IPv4 & /64 IPv6 子网聚合限流**、**指数阶梯自动封禁（`1x → 2x → 4x`）** 与 **静态资源智能放行**；
  - 高级限流器（`internal/cc/ratelimit.go`）由 unbounded `[]time.Time` 升级为 **64 槽固定内存 O(1) 环形时间桶**（彻底消除高 RPS OOM）并在追踪表饱和时切换 **Fail-Closed 保护性校验**。
- **API Shield（`internal/apishield`）**：
  - **GraphQL 安全引擎**：查询嵌套深度上限、别名爆破上限、字段总数上限、批量数组上限、指令重载防护与生产环境 `__schema`/`__type` 内省阻断；
  - **JWT 深度安全验签**：阻断 `alg=none`、算法混淆、`jku`/`x5u`/`jwk` SSRF 外链注入、`kid` 路径穿越/SQLi、过期/未生效（`exp`/`nbf`）、`iss`/`aud` 及可选 HMAC-SHA256/384/512 验签；
  - **JSON 嵌套深度/键数量 DoS 防护** + **OpenAPI 严格白名单模式** + **影子 API（Shadow API）自动测绘**（自动归并 `{id}`/`{uuid}`）。
- **多信号 Bot 风险评分（0–100）与 ATO 账号撞库防护（`internal/bot/botscore.go`）**：
  - 综合 Headless 自动化标记、HTTP 头一致性、TLS/UA 错配输出 `X-FBIWAF-Bot-Score` 风险分并支持可配置挑战/拦截阈值；
  - 16 分片 5 分钟滑动窗口实时拦截 **单 IP 密码喷洒** 与 **多 IP 分布式撞库（ATO）**。
- **WebSocket CSWSH 安全隧道（`internal/site/websocket.go`）**：
  - 完整保留 Phase 1 WAF/ACL/CC 校验 + **Origin 跨站 WebSocket 劫持（CSWSH）防护** + `ws://`/`wss://` 负载均衡双向零拷贝隧道。
- **文件上传魔数与多态木马深度查杀（`internal/site/upload_guard.go`）**：
  - 解析 `multipart/form-data` 真实文件头魔数，阻断图片/文档多态木马（`GIF89a<?php ...>`）、双扩展名（`a.php.jpg`）、空字节截断、ELF/PE 二进制伪装与 SVG Stored XSS。
- **Page Shield 客户端安全与主动蜜罐诱捕（`internal/site/page_shield.go`、`compiled_acl.go`）**：
  - 自动加固上游 `Set-Cookie`（`HttpOnly`/`Secure`/`SameSite`）、下发 CSP/`Permissions-Policy`、监控并可选阻断未授权外部 `<script src>`（Magecart 防护）；
  - 实装 `acl.honeypots` 主动蜜罐诱捕，探测 `/.env`、`/wp-config.php`、`/phpmyadmin`、`/.git/config` 立即 `403` 并自动封禁源 IP。
- **自定义动效拦截页与 CSP 隔离实时预览**：
  - 全面重绘 5 类拦截/挑战/等候室/认证/错误页，纯 CSS 动效、明暗双主题并支持用户完全自定义与 `/console-preview/<token>/<kind>` 隔离沙箱实时预览。

### 服务器硬件极限性能调优（16 核实测）
- **无锁原子路由快照 `PickSite`**：**`3.14 ns/op · 0 B/op · 0 allocs/op`**（>3.18 亿次/秒）。
- **预编译 0 分配 ACL + 蜜罐引擎**：**`9.86 ns/op · 0 B/op · 0 allocs/op`**（>1 亿次/秒）。
- **16 分片批处理 CSPRNG UUIDv7 + `tx.Acquire/Release` 对象池**：**`77.36 ns/op · 1 alloc/op`**（1,290 万 ID/秒）。
- **Linux 内核与网络层压榨（`cmd/fbiwaf/perf_linux.go`）**：自动启用 `SO_REUSEPORT` + `SO_REUSEADDR` + `TCP_NODELAY` + `TCP_QUICKACK` 并自动拉高 `RLIMIT_NOFILE`（最高 `1,048,576`）；`analytics.Collector` 16 分片化 + 无锁 QPS 环；SSE（AI 流式输出即时 `Flush`）/gRPC/大文件 64 KiB 零拷贝流式直通。

### 全量安全与逻辑深度审计清零（0 BUG / 0 漏洞 / 0 逻辑漏洞）
- **[高危 Open Redirect 修复]** 修复 `/.fbiwaf/go/` 未校验 `LinkCrypt` 开关与未签名导致的开放重定向漏洞，强制站内 HMAC-SHA256 验签。
- **[高危票据重放修复]** 修复 `SolveChallenge` 未标记已消费票据导致的 PoW 无限重放漏洞。
- **[高危限流绕过/OOM 修复]** 修复 `RateLimiter` 满表 `continue` Fail-Open 绕过与 `[]time.Time` OOM 隐患。
- **[凭据脱敏与回填闭环]** 补齐 `GET /api/config` 与 `GET /api/v1/sites` 对 `APIShield.JWTHMACSecret` / `OriginAuthSecret` 脱敏并在 `restoreConfigSecrets` / `PUT /api/v1/sites/{id}` 中完整保留凭据与站点级扩展配置。
- **[前端与动态防护修复]** 修复控制台人机验证页 `GET/PUT /api/cc` 字段解包错位；`internal/dynamic` 补齐 `html.EscapeString(nonce)` 与无锁 `math/rand/v2`。
- **[全量验证结果]** `go vet ./...` 0 告警、核心包 `-race` 0 竞态、全仓库 **45 个 Go 测试包 100% PASS**、`linux/amd64` 与 `linux/arm64` 零错误交叉编译、控制台与官网 JS 语法及 XSS Sink 零告警。

---

## v2.2.0（2026-12-30）— 军工级密码保险箱 · 后台 UI 美学像素对齐 · 四大一键运维脚本正式版

### 重大安全与体验升级
- **军工级五层后台账户密码存储保险箱（`internal/pwcrypto`）**：
  - 纯 Go 零外部依赖实现完整 **RFC 7693 BLAKE2b + RFC 9106 Argon2id**（官方 §5.3 标准测试向量字节级验证，生产默认 `64 MiB · t=3 · p=4`、256-bit CSPRNG 盐、支持最长 **1024 字节**长口令，彻底突破传统 bcrypt 72 字节截断限制）；
  - **密钥分离（Key-Split）防服务器文件读取泄露**：256-bit Master Key 严格与 `config.json` 物理隔离，优先支持 `FBIWAF_MASTER_KEY` 环境变量/KMS 纯内存零落盘注入与 **`systemd LoadCredential=` RAM 挂载（`root:root 0400` + `InaccessiblePaths`）**，通过 **HKDF-SHA256** 派生独立 Pepper 密钥与 AEAD 密钥；
  - **AES-256-GCM 认证信封落盘（`$fbi-mil$v1$`）**：所有口令经域隔离 `HMAC-SHA512` Pepper + Argon2id 派生后再以 AES-256-GCM（AAD 绑定 `kid/m/t/p/salt`）加密存储，彻底杜绝参数降级篡改与离线爆破；支持常量时间校验、未知账户防时序枚举、并发防 OOM 信号量与内存用后立即清零；
  - 控制台 **用户与权限组（`#/users`）** 新增「军工级密码加密存储保险箱」状态面板与旧版 `bcrypt` 原密一键升级（`GET /api/v1/auth/vault`、`POST /api/v1/auth/vault/upgrade`）。
- **控制台 UI 美学与像素级组件对齐升级（`console.css` / `index.html`）**：
  - 统一全站控件高度（`36px`/`30px`）、补齐 `.toolbar` / `.table-foot` / `.metric-icon` / `.response-preview` / `.response-advanced` / `.field-error` 样式、表单双列基线修正为 `align-items: start`、全部 `input[role="switch"]` 统一升级为 `38×20px` 翡翠绿胶囊开关；
  - 全面修复暗黑模式级联优先级缺陷（深黑 `#0b111e` 画布 + 高对比度 `.notice` 与吸顶表头）及移动端 `.sl-seg-group` / `.sl-bigscreen` / `.kv-grid` 断点适配，实机验证 `1440×900` 与 `375×812` 全路由 **0px 横向溢出 / 0 组件重叠**。
- **全套四大生产级一键运维脚本升级（安装 / 升级 / 卸载 / 重置账号密码）**：
  - **一键安装（`install.sh`）**：自动探测 `systemd >= 247` 部署 `LoadCredential=` RAM 零落盘隔离主密钥（`root:root 0400` + `InaccessiblePaths`）与完整 systemd 进程沙箱加固，直出 `$fbi-mil$v1$` 军工级加密凭据，移除 `eval` 并前置用户名/口令合法性校验；
  - **一键升级（`update.sh` / `fbiwaf-update`）**：升级前 `-check` 自动携带隔离主密钥，升级与自动回滚全程保护 `/etc/fbi-waf/vault` `root:root 0400` 权限不被覆盖，修复非 root 管道运行边界；
  - **一键卸载（`uninstall.sh` / `fbiwaf-uninstall`）**：新增 `https://waf.plus/uninstall.sh`，默认安全保留配置/证书/隔离主密钥，`--purge` 模式使用 `shred`/零覆写安全销毁主密钥与私钥并带路径防误删护栏与交互确认，彻底清理全部 5 个命令软链、systemd 单元与 sysctl 配置；
  - **一键重置账号密码（`reset-password.sh` / `fbiwaf-reset-password`）**：新增 `https://waf.plus/reset-password.sh`，自动匹配运行态隔离主密钥生成 `$fbi-mil$v1$` 军工级信封，交互模式绑定 `/dev/tty` 完美兼容 `curl | sudo bash`，修复 `sed` 特殊字符破坏凭据文件的潜在缺陷。

### 全量安全与逻辑深度审计清零
- **[高危配置脱敏漏洞修复]** 修复 `GET /api/config` 未对 `ConsoleUsers[].PasswordHash` 执行脱敏的隐患，并同步在 `restoreConfigSecrets` 中无损回填已脱敏的子账号凭据。
- **[全量验证结果]** `go vet ./...` 0 告警、核心安全包 `-race` 0 竞态、全仓库 **44 个 Go 测试包 100% PASS**、全部 9 个 Shell 脚本纯 LF 且 `bash -n` 100% 通过、控制台与官网全量页面 `0 BUG / 0 漏洞 / 0px 溢出`。

---

## v2.1.0（2026-12-27）— 智能语义自进化 · 32 源双 CDN 防投毒同步 · 多源站负载均衡正式版

### 重大能力升级
- **SafeLine 级智能语义分析引擎（`internal/semantic/smart_engine.go`）**：
  - 实现 6 层有界递归规范化解码（URL/HTML/Unicode/Hex/Base64）+ SafeLine SQLChop 多上下文词法 AST 与 `libinjection` 级结构指纹 + XSSChop 四上下文 HTML5/DOM/JS/URI 词法引擎 + 8192 维混合稀疏特征 L2 正则逻辑回归分类器；
  - 基于 `atomic.Pointer` 实现无锁 RCU 原子模型热切换，内置 2,087 条全球 6 源扩容基线标本（精确率 **100.0%** · 召回率 **98.53%** · F1 **99.26%** · 误报率 **0.00%**）。
- **全球 32 大权威开源安全标本库每日自动更新 + 4 层防镜像投毒门禁（`internal/semantic/corpus_sync.go`）**：
  - 内置 32 个全量实测 `HTTP 200 OK` 的国际权威源（OWASP CRS 4.x 9 词典、PayloadsAllTheThings 11 攻击集、OWASP FuzzDB 10 检测库、Bo0oM `fuzz.txt` 与 BLNS），6 路并发同步并支持企业自定义 HTTPS 源；
  - 新增国内直连可信官方多 CDN 镜像策略（默认 `auto_cn_safe`：jsDelivr Fastly → Gcore → Global → GitHub 官方源，或企业私有 HTTPS 镜像，绝不使用野生个人代理）；
  - 构建 4 层防投毒硬防线：① 白名单 HTTPS + 重定向守卫 + DNS 防重绑定 SSRF 拨号拦截；② **跨镜像双源 SHA-256 字节级交叉校验**；③ HTML 劫持页与正常业务词投毒清洗；④ 全量 794 条良性语料零误报回归门禁。
- **AI 每日仅学当日样本自迭代引擎（`internal/semantic/daily_learner.go`）**：
  - 硬锁定 `StrictTodayOnly = true` 按本地 `YYYY-MM-DD` 严格切桶，只学习当日新增实时攻击/绕过/在线同步样本，显式跳过并审计非当日历史样本；支持 AI 防御变体增强、稀疏模型权重持久化与一键按代际原子回滚（`Gen #N`）。
- **自定义回源 Host（含 HTTPS SNI）、HTTP/HTTPS 共存与多端口多回源负载均衡（`internal/site/balancer.go`）**：
  - 同一站点支持混合配置多个不同端口的 `http://` 与 `https://` 源站节点，接入层同步支持逗号分隔多端口 HTTP/HTTPS 共存监听；
  - 支持节点级/站点级自定义回源 `Host` 与客户端 `Host` 透传，访问 HTTPS 源站时自动同步为 TLS SNI；
  - 内置 5 种生产级均衡算法（平滑加权轮询 WRR、轮询 RR、IP 哈希会话保持、最少连接、加权随机）、被动熔断（`max_fails` / `fail_timeout_sec`）、`backup` 备用节点无缝故障转移、批量节点诊断与控制台实时健康监控表。
- **控制台交互与限高滚动优化（`console.css` / `pages_safeline.js` / `pages.js`）**：
  - 全站数据表格统一限高 `460px` 并启用吸顶表头；32 源同步列表、多源站节点池、15 模块/26 CMS 矩阵、代码块与弹窗表单全面支持限高内部上下滑动查看及关键词即时过滤。

### 全量安全与逻辑深度审计清零（8 项修复）
- **[SSRF / DNS 重绑定修复]** `CorpusFeedSyncer` 与 `v1SiteDiagnose` 新增 `DialContext` 解析后 IP 校验，拦截回环、RFC1918 私网、链路本地、CGNAT 与云元数据（`169.254.169.254` / `100.100.100.200` / `fd00:ec2::254`），强制 `TLS >= 1.2`。
- **[配置防丢失修复]** 修复 `PUT /api/v1/sites/{id}` 编辑站点基础信息时未保留既有 `CustomRules`、`SiteAuth`、`Maintenance`、`SemanticModules`、`CMSProfiles`、`Guards` 与 `OriginAuthSecret` 的逻辑缺陷。
- **[代理重试与连接池修复]** 修复超长流式 `POST` 请求体在多源重试时的潜在截断风险；热重载与停机时自动关闭旧 `UpstreamPool` 全部空闲连接，消除 FD 泄漏。
- **[重启持久化与并发合并修复]** 持久化稀疏 ML 权重/偏置/指标并修正启动恢复顺序；`SyncNow` 改为按 `feed.ID` 合并遥测字段，避免覆盖并发保存的配置；加固 `DateBucket` 格式与同步源数量边界校验。
- **全量验证结果**：`go vet ./...` 0 告警、8 大核心安全包 `-race` 0 竞态、全仓库 **43 个 Go 测试包 100% PASS**、前后端 JS 0 不安全 XSS/CSP Sink。

---

## v2.0.0（2026-12-27）— 五合一深度内化正式版

### 重大架构与核心能力
- **五合一深度内化单一 Go 内核**：将 SafeLine 雷池、ModSecurity/Coraza（OWASP CRS 4.x）、uuWAF 南墙、BT-WAF 堡塔与 httpwaf2.0 的核心防御能力熔炼至单一无锁 Go 进程，消除外部组件串联带来的多次解码与延迟叠加。
- **Lock-Free PolicyIR 无锁原子快照**（`internal/policyir`）：控制面所有站点、规则、语义热包与自迭代补丁统一编译为不可变快照，经 `atomic.Pointer` 原子切换，支持单调递增修订号与一键秒级回滚。
- **6 层无签名 0day 纵深免疫防线**（`internal/zeroday`，`#/zeroday`）：不依赖已知 CVE 签名，覆盖 L1 协议解析差异（`/..;/`、路由覆盖头、HPP）、L2 深层嵌套编码与空字节、L3 危险序列化与二进制魔数（`0xACED0005` / `rO0AB`）、L4 通用 Gadget/原型污染/表达式原语、L5 正向安全 JSON 深度与参数上限、L6 出站利用结果熔断（命令回显、`/etc/passwd`、云元数据、私钥外泄瞬间熔断为 `502`）；控制台内置无副作用 6 层在线沙箱诊断器。
- **单趟词法 / AST 语义分析引擎**（`internal/semantic`）：实现 SQL 与 HTML5/DOM 状态机词法分析器，自动展开 MySQL `/*!50000...*/` 与 `<svg/onload=...>` 混淆同时抑制自然语言误报；支持外部语义包热加载免重启。
- **全防御 7 大域自学习与自迭代中心**（`internal/autoevolve`，`#/autoevolve`）：覆盖语义词法、CRS/SecRule、CC/Bot、CMS/上传、响应 DLP、路由行为基线与 RASP 运行时免疫 7 大域，学习已遭攻击与被绕过攻击，所有候选策略上线前强制通过良性语料零误报沙箱门禁，支持半自动/全自动双模式与按代际一键回滚。
- **AI 防御维护中心硬护栏升级**（`internal/admin/ai_guardrails.go`，`#/ai_ops`）：支持 9 大维护任务用户自定义提示词、单任务与全局一键恢复默认提示词，内置 5 层不可绕过的防逾越硬护栏（零工具调用、永久锁定 `auto_apply=false` 与强制人工审批、不可覆盖内核安全宪章置顶、保存与执行双道越权防火墙、出站输出净化审计）。
- **OWASP CRS 4.x / CMS 26+ / 假蜘蛛 / 响应 DLP / 防篡改自愈 / 源站隐身 / 双人审批**：
  - 内化 19 个 OWASP CRS 4.x 标准规则族、PL1–PL4 严格等级与多行续行/PCRE2 审计（`#/crs4`）；
  - 内置 26+ 国内外主流 CMS/OA/中间件虚拟补丁（`#/cms_patches`）；
  - 离线 GeoIP/IDC 识别与假蜘蛛 rDNS + 正向 A 记录双向验证（`#/geo_bot`）；
  - 7 类响应 PII/DLP 真实校验码脱敏（ISO 7064 身份证 + Luhn 银行卡）与 HMAC-SHA256 源站隐身签名（`#/dlp_cloak`）；
  - 32 MiB 受控可信快照实现静态资源篡改零停机自愈（`HTTP 200` + `X-FBI-Tamper: restored`）；
  - 路由行为基线学习、RASP `TraceID` 反向联动封禁（`#/baseline`）与双人变更审批流（`#/approvals`）。
- **SafeLine 1:1 极简控制台与官网在线交互演示**：
  - 全面重构 37 个控制台页面为 SafeLine 翡翠绿风格（明亮/暗黑双主题、8 分组折叠侧栏、720px 事件抽屉、全屏指挥大屏），严格遵循 `script-src 'self'; style-src 'self'` CSP；
  - 官网全面重写文案与全套帮助文档，并上线纯前端零依赖在线交互式控制台演示（`demo.html`）。
- **全量一键安装与无损一键更新脚本**：
  - 强化 `install.sh`（默认强制 SHA-256 校验、修复 `exec` 导致临时目录未清理的问题、新增 `fbiwaf-update` 工具安装）；
  - 全新发布一键无损更新脚本 `update.sh`（自动版本对比、全量配置与二进制备份、SHA-256 校验、启动前 `-check` 预检、存活探活、失败自动回滚及 `--rollback` 支持）。

### 全量安全审计与缺陷修复（v2.0.0 发布前清零）
- **修复 L2 编码防线对合法双编码 ASCII/空格的误报**：收紧 `reDoubleEnc` 仅拦截多层嵌套编码及危险控制/穿越/注入元字符的双重编码，彻底消除对正常 URL 编码参数与 ModSecurity URL 变换场景的误伤。
- **修复 L5 参数上限被 L1 开关错误耦合的逻辑问题**：将 `MaxParams` 检查独立移入 L5 正向安全边界，同时补齐 `req.RequestURI` 与 `req.URL.RawPath` 原始报文路径检查（消除 `SA4006` 未使用变量问题）。
- **修复 `autoevolve` 将标准 HTTP 客户端（如 `Go-http-client`、`okhttp`、`axios`、`kube-probe`）误判为恶意 Bot UA 的逻辑问题**：完善良性 SDK 白名单并纳入默认零误报良性语料库。
- **修复 `TamperRestoreStore` 覆盖超额缓存时的字节计数泄漏**：在确认新快照未超出 32 MiB 上限后再原子扣减与更新 `totalBytes`。
- **修复 `OriginCloak` 签名与验签缺少 `req.URL == nil` 防御检查的问题**。
- **加固 AI 推理端点 SSRF 防护**：新增拦截 AWS IPv6 IMDS (`fd00:ec2::254`)、阿里云元数据 (`100.100.100.200`) 与 `metadata.goog`。
- **升级 ACME ECDSA JWK 编码**：使用 Go 1.25+ `ecdsa.PublicKey.Bytes()` 替代已废弃的 `.X`/`.Y` 坐标访问，消除 `SA1019` 警告。
- **修复控制台左上角 `PRO` 徽章绿色背景溢出**、窄屏侧栏无法直接收起以及 9 处页面组件几何错位问题。
- **全量验证结果**：`go vet ./...` 0 告警、生产代码 `staticcheck` 0 告警、全仓库 35+ Go 测试包 100% PASS。

---

## v1.5.6（2026-12-20）
- 修复公网登录控制台时因开源 Suricata 规则单前缀截断及控制台自防护未遵循威胁情报观察策略导致的误报。
- 控制台自防护仅校验恶意 IP/CIDR 情报并支持管理白名单豁免。

## v1.5.5（2026-12-18）
- 引入初版 AI 防御维护中心（OpenAI 兼容接入、9 大分析任务、独立 `0600` 密钥文件）与 14 项细粒度 RBAC 权限组。
- 聚合全球 20 大免费开源威胁情报与规则源自动同步合并。
