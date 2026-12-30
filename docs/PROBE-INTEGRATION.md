# Go 显式 hook SDK 与 Linux 文件轮询采集端

本文介绍 `fbiwaf/pkg/probe` Go 显式 SDK 与文件轮询接口。当前另有 PHP/Java 运行时入口、Web 进程范围采集、持久队列与本地 relay，完整当前说明见 [探针集成说明](probes/README.md)，真实语言进程到 mTLS ACK 的证据见 [原生端到端验证](probes/NATIVE-E2E.md)。Go 应用必须主动使用 hook；Java 目前是显式 wrapper，PHP 透明 hook 依赖 uopz，生产兼容性与性能门槛尚未验收。

## 构建并检查配置

从 `src/fbiwaf` 模块目录使用 Go 1.23 及以上版本：

```sh
go test ./pkg/probe ./cmd/hips-agent
go build -o hips-agent ./cmd/hips-agent
```

Linux 本地试采集不需要证书或网络。先创建一份明确的演示目录；`--once` 只建立基线后退出，持续模式收到 SIGINT/SIGTERM 后退出：

```sh
mkdir -p /tmp/fbiwaf-probe-demo
printf 'baseline\n' > /tmp/fbiwaf-probe-demo/index.php
./hips-agent --site demo --probe local --dry-run --once --watch-path /tmp/fbiwaf-probe-demo
./hips-agent --site demo --probe local --dry-run --watch-path /tmp/fbiwaf-probe-demo --interval 2s
```

在另一个终端修改演示目录内文件，会产生本地观察事件；输出仅包含事件类型与风险，不包含原始内容或路径。非 Linux 平台明确拒绝文件采集：开发者可运行 SDK 测试和交叉编译，但不能据此声称完成 Linux 运行验收。

## 配置 mTLS 身份

管理端必须开启 HTTPS 并信任探针 CA，管理 CIDR 必须包含采集端实际 socket 来源。每个探针客户端证书必须具有 `clientAuth` EKU 及精确 URI SAN：

```text
spiffe://fbiwaf/site/demo/probe/host01
```

`site` 与 `probe` 均匹配 `[A-Za-z0-9_.-]{1,64}`，且证书中的站点必须已配置。SDK 在启动时核验 SAN 与有效期；管理端依据 TLS `VerifiedChains` 中的叶证书身份授权，不信任 CommonName、转发证书头或管理 token。私钥应仅让运行用户读取。证书轮换后重建 SDK/重启 daemon。

以下命令要求运维已将本机证书部署到所列位置；不要把私钥放入命令行或应用日志：

```sh
./hips-agent --site demo --probe host01 \
  --endpoint https://waf-control.internal:8443 \
  --cert /etc/fbiwaf/probe.crt --key /etc/fbiwaf/probe.key --ca /etc/fbiwaf/server-ca.crt \
  --watch-path /srv/www/demo --watch-path /etc/nginx/nginx.conf \
  --interval 10s --max-files 1024 --max-entries 4096 \
  --max-file-bytes 1048576 --max-scan-bytes 33554432
```

正常联网模式要求 endpoint/cert/key/CA 全部配置，缺失时拒绝启动。endpoint 仅接受 HTTPS origin 或带 `/api/v1` 的 HTTPS URL；禁止用户信息、查询串、fragment 和任意路径。TLS 最低 1.2，默认验证 CA 与服务器主机名，无 `InsecureSkipVerify` 开关；禁止重定向、不自动采用环境代理。每次请求总超时默认 3 秒、最大 30 秒，响应最大 16 KiB，连接数与响应头大小有限。

## 在 Go 应用显式接入

下面是可放入 Go 应用的完整接入函数；参数对应已部署证书和已有数据库连接，错误返回给应用自己的处理逻辑。导入路径 `fbiwaf/pkg/probe` 需要应用使用本模块或通过 Go module replace 指向本仓库 `src/fbiwaf`。

```go
package integration

import (
    "context"
    "database/sql"
    "net/http"
    "net/netip"
    "time"

    "fbiwaf/pkg/probe"
)

func UpdateUser(r *http.Request, db *sql.DB, endpoint, cert, key, ca, userID, name string) error {
    client, err := probe.New(probe.Config{
        Endpoint: endpoint, SiteID: "demo", ProbeID: "app01",
        CertFile: cert, KeyFile: key, CAFile: ca,
        Mode: probe.Observe,
    })
    if err != nil { return err }
    defer func() {
        ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
        defer cancel()
        _ = client.Close(ctx)
    }()
    // 生产中客户端应由应用生命周期创建一次并复用，此函数展示完整生命周期。
    trusted := []netip.Prefix{netip.MustParsePrefix("10.42.0.0/24")}
    ctx := probe.FromHTTPRequest(r, trusted)
    // 始终参数化 SQL；参数值不会进入探针事件。
    _, err = client.SQLExec(ctx, db, probe.Assessment{},
        "UPDATE users SET name = ? WHERE id = ?", name, userID)
    return err
}
```

`SQLExec`/`SQLQuery` 封装 `ExecContext`/`QueryContext`；检测 SQL 模板中的少数字面高危签名，也接受应用显式传入 `Assessment{Risk: probe.High, RuleID: "business-policy"}`。这是可解释的本地签名与 caller decision，不是 AI、污点传播或完整 SQL 语义检测；会有漏报和误报，先观察再调整。

`ExecCommand(ctx, assessment, executable, args...)` 直接执行参数向量，无自动 shell，不捕获/上报 stdout、stderr，应用应传入有截止时间的 context。显式 shell 程序名会产生高危事件；任意应用业务策略可通过 Assessment 报告高危。`FileOpen(ctx, assessment, path)` 是只读显式 hook，检测常见目录穿越/敏感路径并接受 caller decision；它不是文件沙箱，也不替代业务文件路径访问控制。三个 hook 均先评估，阻断时返回 `probe.ErrBlocked`，底层操作不会执行。

高危 hook 仅上报 hook 类型、稳定规则 ID、最多前 64 KiB 输入的 SHA-256；不含 SQL 原文、参数、命令参数、文件内容、调用栈或请求体。直接调用 `Report(Event)` 的应用必须自行保证 `Statement/Path` 已脱敏，SDK不会自动识别任意敏感数据。生产日志仅记录错误类别与 `Stats()` 计数，不记录证书密钥、原始请求/响应 body。

## 可信 trace 与攻击来源

`FromHTTPRequest` 默认从 socket `RemoteAddr` 取得来源，并生成本地 trace。仅当即时 socket peer 命中显式 trustedGateways CIDR 时读取 `X-Trace-ID` 和 `X-FBIWAF-Client-IP`；不读取 X-Forwarded-For。上游网关必须覆盖这两个头，以及 `X-FBIWAF-Observe-Only: true`（观察/镜像请求），禁止客户端伪造。CIDR 必须只包含真正的网关，应用端口应只允许该网关连接。受信网关没有提供有效来源时，来源留空，不把网关 IP 用作攻击者。

非 HTTP 入口可通过 `WithRequest(ctx, Metadata{TraceID: ..., ClientIP: ..., Mirror: ...})` 显式提供已认证的上下文；禁止把未经认证的头原样传入。无请求上下文的 hook 会生成 `app-` 独立 trace，无 client IP，仅告警。HIPS 每次变更产生 `hips-` 独立 trace，不能据此声称关联了真实 HTTP 请求。

## 观察、阻断与异步交付

默认 `Mode: Observe`。所有观察与镜像事件均携带 `is_mirror_traffic=true`，后端只能告警，不自动 ban。HIPS 始终观察，不设置客户端 IP，不自动阻断文件操作。

应用显式配置 `Mode: Block` 可开启本地预设 hook 阻断；这是离线时保留的本地配置。若同时设置 `AllowRemoteBlock: true`，仅在最近有效心跳响应的 `block_enabled=true` 时允许阻断；未授权、离线、响应身份不符或心跳失败立即撤销远程资格，最长有效期为两个心跳周期且不超过 90 秒。SDK本身不会绕过观察模式。管理端 PUT `/api/v1/rasp/probes` 设置 `mode=alert/block`，新探针默认 alert，离线探针不允许接收 block。

事件由后台 worker 发送。当前 Go reporter 在接受事件前写入有界私有 spool，网络失败保留未确认事件并重试；这会在调用侧产生落盘开销，需要在业务环境测量。服务端 HTTP 200、身份与 event_id 匹配的 accepted ACK 才可清理文件，202 入队响应不作为持久 ACK。批量最多 50 条且最多 900 KiB；重试最长保留 60 分钟，受条数/字节容量限制。`Stats()` 提供 delivered/failed/dropped/pending 等计数；delivered 表示收到协议 ACK，不代表外部通知、训练或后续所有处理已完成。`Close(ctx)` 有界退出；未确认的持久文件留待恢复。该语义是有界至少一次投递，服务端重启会丢失当前内存去重历史，不承诺 exactly-once。准确默认值和配置以 [当前探针说明](probes/README.md) 与 SDK 为准。

|请求|字段与响应|
|---|---|
|POST `/api/v1/rasp/heartbeat`|`id,site_id,runtime,version`；响应 `{code:200,data:{id,site_id,block_enabled,...}}`|
|POST `/api/v1/rasp/events`|`probe_id,trace_id,site_id,client_ip?,risk_level,hook_type,statement?,is_mirror_traffic,action_blocked`|
|POST `/api/v1/hips/events`|同事件格式，以 `event_type,path` 表达文件变更，client_ip 留空；200 且匹配 event_id 的 accepted ACK 才能清队列|

risk_level 数字 1～5 分别为 INFO/LOW/MEDIUM/HIGH/CRITICAL。站点/探针身份必须匹配证书；400 为字段错误、401/403 为身份或管理 CIDR 拒绝、409 为模块关闭、503 为队列/服务不可用。SDK 仅记录状态码，不回显服务端响应 body。

## 轮询范围与限制

采集仅支持明确 allowlist 的现有文件/目录，不允许 `/`、相对路径、重叠根目录或 symlink 根/祖先路径。Linux 每一级路径通过持有的目录描述符执行 `openat(O_NOFOLLOW)`，目录打开附加 `O_DIRECTORY`，文件读取前核验 regular file，`O_NONBLOCK` 避免 FIFO 替换卡住。目录中的 symlink 和非 regular file 跳过，不跟随。目录根锚定启动时的 inode；根目录被整体替换时需重新创建 watcher/重启。不要将不可信挂载点加入白名单，也不要让采集账户拥有挂载权限。

默认限制为 32 个根、1024 文件、4096 目录条目、单文件 1 MiB、单轮 32 MiB、32 层深度；硬上限分别 32/10000/50000/16 MiB/256 MiB/32。每轮读入文件内容仅用于哈希和少数字面 Webshell 签名，不上报内容。首次扫描建立进程内基线，已存在恶意文件不自动触发事件；后续新增、内容/权限变化、删除产生事件。显式文件根的变更为 HIGH，目录中的普通变化为 MEDIUM，可疑 PHP/JSP/ASP 字面命中为 HIGH。服务器收到路径哈希，运维需用相同 root 顺序与相对路径计算映射，不直接获得真实路径。

权限失败、文件/目录超限或读取异常导致整轮失败，保留旧基线，不误报批量删除。轮询可能错过两个周期之间的瞬时变化，不能归因进程、用户、系统调用或 HTTP client；不检测提权、rootkit、内存攻击。不持久化基线，重启重新建立。对关键文件无读权限时必须调整最小权限或单独监控，禁止为扩大覆盖默认以 root 扫全盘。

## 验证证据与待验收项

Evidence：Windows Go 1.23.12 本地 `go test -v -timeout 45s ./pkg/probe ./cmd/hips-agent` 已通过，覆盖真实 httptest mTLS 握手/SPIFFE、CA 与 hostname 拒绝、事件 JSON、队列满/大小/网络失败/重定向/响应限额/超时、显式 hook 阻断/观察/脱敏、可信上下文和参数限制。

Finding：安全传输和显式 Go hook 在本地可执行；Linux 轮询专用测试包含哈希变更、symlink escape 拒绝、文件数/字节预算、失败不替换基线。当前宿主机无可用 Linux/WSL，Linux 测试只交叉编译，未实际运行；没有外网联调、常驻服务启动、72h 长稳或吞吐指标证据。

Path：源码位于 `src/fbiwaf/pkg/probe` 与 `src/fbiwaf/cmd/hips-agent`；在 Linux 上执行以下命令完成剩余运行验收：

```sh
go test -v -race ./pkg/probe ./cmd/hips-agent
```

测试只绑定本机临时 HTTPS 端口、使用临时 CA/证书和临时文件；不需要生产证书、外网或 root。
