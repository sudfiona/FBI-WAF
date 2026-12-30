# 融合 WAF 管控 API v1

Base path: `/api/v1`. 所有 API 响应统一为 `{ "code": <HTTP status>, "msg": "...", "data": ... }`，`code` 与 HTTP 状态一致；规范示例中的成功 code 0 未采用。管理请求受 `admin.management_allowed_cidr` 限制，并使用 `Authorization: Bearer <admin.api_token>`（配置 token 至少 32 字符）或现有控制台 Basic 凭据认证。`admin.secret` 不可作为 Bearer token。两种认证的写请求均检查 Origin 与 Fetch Metadata，也都受失败限速影响。旧 `/api/*` 接口保持可用。

本文是操作索引，不替代 [OpenAPI 合同](../src/fbiwaf/api/openapi.json)及[规范覆盖矩阵](SPEC2-COVERAGE.md)。以下描述以当前源码为准；本地测试不代表生产部署验收。

写请求必须发送 `Content-Type: application/json`，请求体最多 1 MiB，JSON 须为单一 object，不允许未知字段或尾随 JSON。错误响应仍使用统一信封。管理认证失败返回 401/403；错误方法 405 并带 Allow。

| 路径 | 方法 | 说明 |
|---|---|---|
| `/sites` | GET, POST | 站点列表/创建；创建时提供 `domain` 或 `domains`、`upstream`，可省略 `id` 自动生成。新站点默认融合策略。 |
| `/sites/{id}` | GET, PUT, DELETE | 详情、完整站点基础信息替换、删除（至少保留一个站点）。PUT 要求有效 id、域名与 HTTP(S) upstream；`mode` 为 off/monitor/block，`run_mode` 为 reverse_proxy/mirror/cloud_gateway；省略 fusion 保留旧策略。响应 site 行含 `enable` 与 `fusion_enabled`。 |
| `/sites/{id}/policy` | GET, PUT | 获取/保存 `fusion.Policy`。PUT 将提供的 JSON 字段合并到当前策略快照；未提供的字段保持原值，布尔值 `false` 和 TTL `0` 可显式写入。调用方宜先 GET、修改后提交完整快照以避免并发覆盖。阈值、权重、模式与名单由核心 `Policy.Validate()` 校验。策略持久化到 config.Site.Fusion 后热重载。 |
| `/sites/{id}/whitelist` | GET, POST, DELETE | `GET` 返回ips/paths/parameters/legacy_paths。IP/路径写请求 `{ "type":"ip"|"path", "value":"..." }`；精确参数白名单使用 `{ "type":"parameter", "entry": {...} }`，拒绝同时传value，字段见OpenAPI。策略持久化；IP支持单地址/CIDR，路径须绝对且无query/fragment。 |
| `/global/blacklist` | GET, POST, DELETE | `GET` 汇总配置 ACL 手动名单、融合中心临时名单、CC 动态封禁。POST `{ip, site_id?, ttl_sec?, reason?}`；无 TTL 的全局手工名单落盘，带 TTL 的 Fusion 封禁为有界内存。DELETE 同样按 ip/site_id 删除。 |
| `/alerts` | GET | 过滤 `trace_id, site_id, status, start_time, end_time`，分页 `limit`(1–1000，默认100)/`offset`(最多10000)。只包含融合中心保留期内告警，带 `storage: memory_bounded`。 |
| `/alerts/{id}` | PUT | `{ "status":"open"|"handled"|"resolved"|"false_positive", "note":"..." }`。误报调用核心真实样本标注与精确请求临时放行；不执行模型训练。 |
| `/stats/overview` | GET | 本机审计总数/拦截/放行、CC计数、规则引擎统计、保留告警的风险/裁决/攻击类型统计及全局 mode。 |
| `/nodes` | GET | 本机状态及可选mTLS心跳节点。QPS/P95仅在真实观测可用且新鲜时返回，否则null；远端状态可能partial，不代表集群HA。 |
| `/nodes/{id}/drain` | POST | 只支持本机摘流，可选 `{ "draining": true }`；远端不支持，不冒充成功。 |
| `/rules` | GET, POST | GET支持q/file/limit。POST创建专用托管规则文件，先验证完整候选规则集，保存失败回滚；不是任意文件上传。具体请求schema见OpenAPI。 |
| `/rules/{id}` | PUT, DELETE | 已加载规则可启停；只有专用托管规则可改内容或物理删除，内置规则禁止物理删除。 |
| `/rasp/probes` | GET, PUT | 有心跳记录才展示探针；TTL90秒，容量有界。旧PUT `{id,mode:"off"|"alert"|"block"}`仍兼容；未知/离线探针不能设block，过期策略不能授予阻断资格。 |
| `/rasp/probes/{id}` | PUT | 合同模式更新路径，body `{ "mode":"off"|"alert"|"block" }`；模式通过后续心跳轮询返回，不声称服务端推送。 |
| `/stats/timeseries` | GET | 对保留审计窗口聚合，附窗口coverage；不是全历史时序数据库。 |
| `/alerts/{id}` | GET | 返回告警及可用的脱敏捕获请求，明确capture可用性；不执行活跃请求回放。 |
| `/samples` | GET, POST | GET列保留样本及反馈健康状态；POST录入已配置站点的漏报恶意样本，固定test分区，不能由调用方伪造benign训练标签。 |
| `/samples/export` | POST | 提供version/provenance/license及显式synthetic标记，导出数据集；`training_executed:false`，不是训练或生产模型发布。 |
| `/response-pages` | GET, PUT | 非规范合同扩展：只读取/完整替换全局响应页主题，`data`直接为14字段主题对象，PUT请求体也直接为主题；`{}`恢复内置默认。独立保存无需回传全部站点和凭据；站点`response_pages`支持省略/null继承、{}内置及自定义整体覆盖。见[配置方法与模板](ops/RESPONSE-PAGES.md)。 |
| `/system/health`, `/system/license` | GET | 管理认证后的本机健康与自托管能力信息，不是公开探活或商业授权破解接口。 |
| `/rasp/heartbeat` | POST | 探针通过 mTLS 上报 `{id?,site_id?,runtime,version?,hostname?}`；站点与 probe ID 必须与证书一致。成功响应 data 为服务端探针状态，含 mode、online、block_enabled。 |
| `/rasp/events`, `/hips/events` | POST | mTLS 探针事件上报；服务端覆盖事件源及 site_id，事件进入有界异步队列，满时返回 503。镜像/monitor/off/audit-only 或无 client IP 强制仅观察。HIPS 无 client IP 可上报但不能触发 IP 封禁。 |
| `/webhook` | GET, PUT, PATCH | GET 返回 `{config, secret_configured, status}`，Webhook.Secret 不返回明文。PUT/PATCH 接受 `{enabled,url,secret,queue_capacity,timeout_sec,max_retries}`，只更新指定字段，secret 留空或 `********` 表示保留旧值。启用时 secret 至少 32 字节、URL 必须 HTTPS 且无 userinfo/fragment，queue_capacity 0–10000、timeout_sec 0–60、max_retries 0–10。告警经后台有界队列 POST，附 `X-FBIWAF-Timestamp` 与 `X-FBIWAF-Signature: sha256=<HMAC-SHA256(timestamp.body)>`；解析 DNS 后只连接公网地址、禁跟随重定向；Webhook 设置修改持久化。状态含 delivered/failed/dropped/retries/last_error。 |

## 探针证书身份

探针事件和心跳仅接受 TLS 验证过的叶证书 URI SAN：`spiffe://fbiwaf/site/{siteID}/probe/{probeID}`。body 中身份字段（如果有）必须匹配 SAN。证书未验证、站点不存在、身份冲突、模块策略关闭会分别得到拒绝响应。不能用管理 Bearer/Basic 认证代替 mTLS。listener 的服务端 TLS、Probe CA 配置变更需要重启 listener。

全局/站点 `mode=monitor|off`、`run_mode=mirror` 与 `rules.audit_only` 控制旁路语义；探针 body 不能将审计事件改成阻断事件。探针在线状态是 90 秒内真实收到的心跳。

## 存储与能力边界

站点、Fusion Policy、全局手工 ACL 黑名单、Webhook 配置通过配置校验、原子落盘并热重载。告警查询窗口、探针注册表、临时融合封禁与探针模式仍是进程内有界状态；重启不能恢复这些状态。反馈样本支持私有持久归档与重启恢复，需正确配置存储并检查返回的反馈健康状态；导出不等于生产训练发布，见[样本闭环说明](model/FEEDBACK.md)。

策略watch/gRPC订阅、本地last-good及可选持久修订已有独立实现；这不等于多控制器HA。节点列表可接入mTLS心跳，但远端摘流仍不支持。探针客户端持久队列与中心内存队列、Webhook队列是不同生命周期，不应笼统保证重启不丢事件。详见[覆盖矩阵](SPEC2-COVERAGE.md)。旧配置中 `Site.Fusion == nil` 表示该站点尚未启用 Fusion Policy，列表显式返回 `fusion_enabled:false`；新建站点默认策略开启。

规则端点仅管理受控规则资源；不支持的内置规则物理删除、伪造在线探针、未确认的Webhook投递或未执行的模型训练不会以成功响应冒充已完成。
