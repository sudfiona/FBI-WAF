<div align="center">

<img src="./docs/assets/wordmark.svg" alt="FBI-WAF" width="320" />

# FBI-WAF Pro

**下一代全栈自研高性能 Web 应用防火墙（Next-Generation All-in-One Go WAF）**

单二进制零外部依赖 · 无锁零分配极速内核 · 64 分片自适应防 CC · 智能语义自进化 · API Shield · 6 层 0day 免疫 · 军工级密码保险箱

[![Release](https://img.shields.io/github/v/release/sudfiona/FBI-WAF?color=00b578&label=Release)](https://github.com/sudfiona/FBI-WAF/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/sudfiona/FBI-WAF/ci.yml?label=CI&color=00b578)](https://github.com/sudfiona/FBI-WAF/actions)
[![Go Version](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](./LICENSE)
[![Arch](https://img.shields.io/badge/Linux-amd64%20%7C%20arm64-2496ED?logo=linux&logoColor=white)](https://github.com/sudfiona/FBI-WAF/releases)

[官方网站 (waf.plus)](https://waf.plus) · [在线控制台演示](https://waf.plus/demo.html) · [完整更新日志](./CHANGELOG.md) · [安全策略](./SECURITY.md)

</div>

---

## 项目简介

**FBI-WAF** 是一款纯 Go 编写的**单二进制、零外部数据库依赖**企业级下一代 Web 应用防火墙。将**智能语义词法分析（SQLChop / XSSChop AST）**、**核心规则与 SecLang 引擎**、**64 分片自适应防 CC**、**API Shield（GraphQL / JWT / OpenAPI / 影子 API）**、**Bot 0–100 风险评分与 ATO 撞库防护**、**6 层无签名 0day 纵深免疫**、**全防御 7 域自学习自迭代** 与 **带 5 层硬护栏的 AI 安全维护中心** 全部内化于同一无锁高性能进程之中。

> 每条 HTTP / HTTPS / WebSocket / SSE / gRPC 请求只需**一次解码、一次无锁快照路由与全链路 `X-Trace-ID` 证据归并**，同时内嵌极简现代 Web 控制台（支持明暗双主题、移动端自适应与严格 CSP）。

---

## 核心架构

```mermaid
flowchart LR
    Client["Client (HTTP/1.1 · HTTP/2 · HTTPS · WS · SSE · gRPC)"] --> Listener["Linux SO_REUSEPORT / TCP_QUICKACK / RLIMIT_NOFILE"]
    Listener --> Router["Lock-Free Atomic Snapshot Router (3.14 ns/op · 0 alloc)"]
    Router --> ACL["Pre-Compiled ACL & Active Honeypots (9.86 ns/op · 0 alloc)"]
    ACL --> CC["64-Shard Adaptive Anti-CC & Single-Use PoW"]
    CC --> BotAPI["Bot Risk Score (0-100) · ATO · API Shield · Upload Magic Guard"]
    BotAPI --> Engine["6-Layer 0day Shield · Smart Semantic AST · Core Rules · 26+ CMS"]
    Engine --> Proxy["Multi-Origin Load Balancer (HTTP+HTTPS · Custom Host/SNI · SSE/WS Stream)"]
    Proxy --> Egress["Outbound L6 0day Meltdown · DLP Redaction · Tamper Auto-Restore · Page Shield"]
    Egress --> Origin["Backend Origin Pool"]
```

---

## 核心安全能力矩阵

| 防护域 | 核心内置能力 |
| :--- | :--- |
| **企业级防 CC & DDoS** | **64 分片加权滑动窗口**（消除整秒边界 2× 突发）、一键紧急防 CC 护盾（手动 + QPS 自动触发）、动态自适应 PoW（`L3→L4→L5`）与 16 分片单次票据防重放、Slowloris 单 IP 并发连接上限、热点 URI 缓存穿透检测、4xx/5xx 扫描洪泛自动封禁、`/24` & `/64` 子网聚合、指数阶梯封禁、静态资源智能放行、64 槽固定内存 O(1) 环形限流器（Fail-Closed） |
| **API Shield（API 安全）** | **GraphQL 防护**（嵌套深度 / 别名爆破 / 批量查询 / 指令重载 / `__schema` 内省阻断）、**JWT 深度验签**（阻断 `alg=none` / 算法混淆 / `jku`·`x5u` SSRF / `kid` 注入 / `exp`·`nbf` / HMAC 验签）、**JSON 嵌套与键数 DoS 防护**、**OpenAPI 严格白名单**与**影子 API 自动测绘**（自动归并 `{id}`/`{uuid}`） |
| **Bot 管理与 ATO 撞库防护** | **0–100 多信号 Bot 风险评分**（Headless 自动化 / 协议头一致性 / TLS-UA 错配，输出 `X-FBIWAF-Bot-Score`）、**16 分片 ATO 撞库盾**（单 IP 密码喷洒 + 多 IP 分布式撞库）、离线 GeoIP/IDC 识别、搜索引擎真假蜘蛛 rDNS + 正向 A/AAAA 双重校验 |
| **智能语义与 0day 免疫** | 6 层递归规范化解码 + **SQLChop / XSSChop AST 词法分析** + 8192 维稀疏混合模型；**全球 32 大权威开源安全标本库每日同步**（双 CDN SHA-256 防投毒交叉校验 + AI 每日仅学当日样本自迭代）；**6 层无签名 0day 纵深免疫**（解析差异、深层编码、序列化魔数、通用 Gadget/原型污染、正向边界、L6 出站利用熔断） |
| **核心规则与虚拟补丁** | 内置 19 大标准规则族（PL1–PL4）、SecLang 兼容审计与字面量预过滤器、**26+ 主流 CMS / OA / 中间件虚拟补丁**、可视化自定义规则引擎、全球 20 大免费开源威胁情报自动合并 |
| **现代协议与文件安全** | **WebSocket CSWSH Origin 安全隧道**（`ws://`/`wss://`）、**SSE/AI 流式输出 & gRPC 64 KiB 零拷贝直通**、**multipart 文件上传真实魔数查杀**（拦截多态木马 `GIF89a<?php`、双扩展名、空字节截断、ELF/PE 伪装、SVG XSS） |
| **客户端与源站安全** | **Page Shield**（Cookie 自动加固 `HttpOnly`/`Secure`/`SameSite`、CSP/`Permissions-Policy`、Magecart 未授权外链 `<script>` 监控阻断）、**静态网页防篡改零停机自愈**、**响应 PII/DLP 脱敏**（身份证 ISO 7064 / 银行卡 Luhn / AK 私钥）、**HMAC 源站隐身**、**主动蜜罐诱捕自动封禁** |
| **流量治理与高可用** | 多端口 HTTP/HTTPS 共存监听、同站点混合 HTTP/HTTPS 多源站负载均衡（平滑加权轮询 WRR / RR / IP-Hash / 最少连接 / 随机 + 自定义回源 Host/SNI + 被动熔断 & `backup` 故障转移）、排队等候室、请求防重放、站点 SSO 认证、ACME 自动证书签发 |
| **控制面与军工级安全** | **军工级五层密码保险箱**（纯 Go RFC 9106 Argon2id 64 MiB + HKDF 密钥分离 + HMAC-SHA512 Pepper + AES-256-GCM AEAD + `systemd LoadCredential=` RAM 隔离）；**AI 防御维护中心（5 层不可绕过防逾越硬护栏）**；双人变更审批流；严格 CSP 控制台与 5 类动效拦截页沙箱预览 |

---

## 服务器硬件极限性能（实测基准）

> 测试环境：AMD Ryzen 7 9700X（16 线程），`go test -bench=. -benchmem ./internal/site/...`

| 核心热路径模块 | 16 核并行延迟 | 内存分配 | 吞吐量 / 说明 |
| :--- | :---: | :---: | :--- |
| **无锁原子路由 `PickSite`** | **`3.14 ns/op`** | **`0 B/op · 0 allocs`** | **> 3.18 亿次/秒**，`atomic.Pointer` 不可变快照 |
| **预编译 ACL + 主动蜜罐引擎** | **`9.86 ns/op`** | **`0 B/op · 0 allocs`** | **> 1.01 亿次/秒**，零 CIDR 重复解析 |
| **批处理 CSPRNG UUIDv7 追踪 ID** | **`77.36 ns/op`** | **`48 B/op · 1 alloc`** | **1,290 万 ID/秒**，16 分片 4 KiB 熵缓冲 |
| **64 分片自适应防 CC 引擎** | **多核线性扩展** | **32 B 滑窗 / 键** | 消除全局锁争抢与跨秒 2× 突发 |
| **Linux 内核网络层自动调优** | 启动自动生效 | — | `SO_REUSEPORT` + `TCP_NODELAY` + `TCP_QUICKACK` + `RLIMIT_NOFILE`（最高 `1,048,576`） |
| **请求对象池 & 流式代理** | `tx.Acquire/Release` | 64 KiB `sync.Pool` | SSE / gRPC / 音视频 / 大文件零拷贝直通，不占 4 MiB 堆缓冲 |

---

## 快速部署

### 方式一：Linux 一键全量安装（推荐，支持 `amd64` / `arm64`）

自动校验 SHA-256、探测 `systemd >= 247` 启用 `LoadCredential=` 隔离主密钥、生成带本机 SAN 的 RSA-3072 控制台 HTTPS 证书并注册守护服务：

```bash
# 1. 一键在线安装
curl -fsSL https://waf.plus/install.sh | sudo bash

# 2. 一键无损升级（自动备份 + 启动前预检 + 探活失败自动回滚）
curl -fsSL https://waf.plus/update.sh | sudo bash

# 3. 一键重置后台账号密码（军工级 Argon2id + AES-256-GCM 加密）
curl -fsSL https://waf.plus/reset-password.sh | sudo bash -s -- --interactive

# 4. 一键安全卸载（默认保留配置与密钥；加 --purge --yes 覆写销毁）
curl -fsSL https://waf.plus/uninstall.sh | sudo bash
```

### 方式二：GitHub Releases 离线包安装

从 [GitHub Releases](https://github.com/sudfiona/FBI-WAF/releases) 下载对应架构压缩包与 `SHA256SUMS`：

```bash
sha256sum -c fbi-waf-2.3.0-linux-SHA256SUMS.txt --ignore-missing
tar -xzf fbi-waf-2.3.0-linux-amd64.tar.gz
cd fbi-waf-2.3.0-linux-amd64
sudo ./install.sh
```

### 方式三：Docker Compose 部署

```bash
git clone https://github.com/sudfiona/FBI-WAF.git
cd FBI-WAF
docker compose up -d --build
```

默认端口映射：数据面 `8080` / `8443`，管理控制台与控制面 API `9443`。

### 方式四：源码编译与测试

```bash
git clone https://github.com/sudfiona/FBI-WAF.git
cd FBI-WAF/src/fbiwaf

# 运行全量静态检查与 45 个包单元测试
go vet ./...
go test ./...

# 编译单二进制（内嵌完整 Web 控制台与规则集）
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o fbiwaf ./cmd/fbiwaf

# 生成配置模板、军工级密码信封与密钥
./fbiwaf -init -config config.json
./fbiwaf -hashpass 'YourStrongPassword!'
./fbiwaf -gensecret

# 校验配置与规则并启动
./fbiwaf -check -config config.json
./fbiwaf -config config.json
```

---

## 核心管理面 API 概览

控制面提供完整 RESTful OpenAPI 3.0 接口（支持 Basic 认证与 `Authorization: Bearer <api_token>`）：

| 端点 | 功能 |
| :--- | :--- |
| `GET / PUT /api/cc` · `POST /api/cc/under-attack` | 64 分片自适应防 CC 策略配置与一键紧急防 CC 护盾 |
| `GET / PUT /api/v1/enterprise-shield` | API Shield（GraphQL/JWT/影子 API）、Bot 风险评分/ATO、Page Shield、上传查杀与蜜罐配置 |
| `GET /api/v1/semantic/smart` · `POST /api/v1/semantic/smart/sync-now` | 智能语义引擎、全球 32 大权威源防投毒同步与 AI 每日自学习 |
| `GET / PUT /api/v1/zeroday` · `POST /api/v1/zeroday/test` | 6 层无签名 0day 纵深免疫与在线沙箱诊断 |
| `GET / PUT /api/v1/autoevolve` | 全防御 7 域自学习自迭代与按代际一键回滚 |
| `GET / PUT /api/v1/ai/*` | AI 防御维护中心（自定义提示词 + 5 层硬护栏） |
| `GET /api/v1/auth/vault` · `POST /api/v1/auth/vault/upgrade` | 军工级密码保险箱态势与旧版 bcrypt 一键升级 |
| `GET / PUT /api/v1/sites` · `GET /api/v1/sites/{id}/upstreams` | 多端口 HTTP/HTTPS 站点与负载均衡健康状态 |
| `GET / PUT /api/v1/response-pages` | 5 类动效拦截/挑战/等候室/认证页自定义与沙箱预览 |

---

## 仓库目录结构

```text
FBI-WAF/
├── src/fbiwaf/                 # 核心 Go 源码模块（单二进制零依赖）
│   ├── cmd/                    # 主程序 fbiwaf、hips-agent 及压测/诊断工具
│   ├── internal/
│   │   ├── apishield/          # GraphQL / JWT / JSON DoS / OpenAPI & 影子 API
│   │   ├── bot/                # 0-100 Bot 风险评分、ATO 撞库盾、假蜘蛛 rDNS
│   │   ├── cc/                 # 64 分片自适应防 CC、动态 PoW 防重放、O(1) 环桶限流
│   │   ├── semantic/           # SQLChop/XSSChop AST、32 源防投毒同步、每日自学习
│   │   ├── zeroday/            # 6 层无签名 0day 纵深免疫防线
│   │   ├── autoevolve/         # 全防御 7 域自学习与零误报门禁内核
│   │   ├── pwcrypto/           # 军工级五层密码保险箱（Argon2id + HKDF + AES-GCM）
│   │   ├── site/               # 无锁代理内核、多源均衡、WebSocket、上传查杀、Page Shield
│   │   ├── rules/ & seclang/   # 核心规则与 SecLang 规则引擎
│   │   ├── admin/              # 控制面 API 与内嵌 Web 控制台（零外部框架）
│   │   └── ...                 # ACME、GeoIP、CMS 26+、等候室、防重放、审批流、Syslog 等
│   └── pkg/probe/              # 应用侧 RASP 探针 SDK
├── probes/                     # Java & PHP 应用侧 RASP 探针源码与测试
├── deploy/                     # 生产级部署脚本与多架构构建工具
├── docs/                       # 架构设计、API 契约与部署技术文档
├── Dockerfile                  # 多阶段静态编译非 root 容器镜像
├── docker-compose.yml          # 一键容器编排
├── CHANGELOG.md                # 完整版本更新日志
├── SECURITY.md                 # 安全架构与漏洞披露政策
├── CONTRIBUTING.md             # 贡献与测试规范
└── LICENSE                     # Apache License 2.0
```

> 注：官方网站静态源码不在本仓库维护，本仓库专注 **FBI-WAF** 核心网关引擎、内嵌管理控制台、RASP 探针、部署编排与技术文档。

---

## 质量与安全审计保障

- **全量单元测试**：`go test ./...` 覆盖全部 **45 个 Go 包** 100% 通过。
- **并发竞态清零**：`go test -race` 覆盖核心数据面与控制面并发模块，0 数据竞争。
- **实机全接口验收**：全部 80+ 管理面 API、22 项配置往返保存、12 项实时数据面攻防与全控制台页面 100% 通过。
- **静态与前端安全**：`go vet ./...` 0 告警；控制台 JS 100% 通过 `node --check` 与零危险 DOM/eval Sink 审计，全站严格 CSP。
- **持续集成**：内置 [GitHub Actions CI](./.github/workflows/ci.yml) 自动执行 `go vet`、`-race`、全量测试、`amd64`/`arm64` 交叉编译、JS 审计与 Shell `bash -n` 校验。

---

## 开源协议

本项目基于 [Apache License 2.0](./LICENSE) 开源协议发布。欢迎提交 Issue 与 Pull Request！
