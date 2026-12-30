# 异步 Webhook 告警

Webhook 在管理控制台的 `/api/v1/webhook` 配置。GET 返回 v1 envelope，`data.config` 含 enabled、URL、队列容量、超时和重试设置但不含 Secret；`secret_configured` 表示是否已设置密钥。PUT/PATCH 局部更新，Secret 留空或使用 `********` 时保留原值。设置的新 Secret 至少 32 字节。状态包含 delivered、failed、dropped、retries 和 last_error。

默认仅允许 HTTPS。URL 禁止 userinfo 和 fragment，目标每次发送前重新解析 DNS；任一解析地址属于非公网地址（含环回、私网、链路本地、保留地址）就拒绝。TCP 连接固定使用已验证的解析 IP，HTTP 代理关闭，不跟随重定向。成功响应为任意 2xx。

每个事件发送紧凑 JSON（告警 id、客户端 IP、站点/追踪 id、判决、风险、聚合次数、更新时间和精简证据）；不包含原始请求、Cookie、请求头或请求体。`X-FBIWAF-Timestamp` 为 Unix 秒，`X-FBIWAF-Signature` 为 `sha256=` 加 HMAC-SHA256 十六进制，MAC 输入为 `timestamp + "." + 原始 JSON 字节`，密钥为 Secret。

队列有界，默认 128。每秒读取 Fusion 告警快照，按 ID 和 `updated_at` 推送新增/聚合更新；队列满时增加 dropped。网络请求在后台执行，默认 5 秒超时，退避重试默认最多 3 次；关闭 dispatcher 会取消轮询和在途请求并等待 worker 退出。URL 更新时旧 generation 被取消，待发旧端点事件会清空。关闭通知后，`enabled=false` 立即停止新发送。

配置示例：

```json
{
  "webhook": {
    "enabled": true,
    "url": "https://alerts.example.net/fbiwaf",
    "secret": "replace-with-at-least-32-random-bytes",
    "queue_capacity": 128,
    "timeout_sec": 5,
    "max_retries": 3
  }
}
```

仅允许在单元测试中注入本地 RoundTripper；生产实现始终校验证书，不提供跳过 TLS 验证的选项。