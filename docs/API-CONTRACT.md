# FBI-WAF 管理面 API 契约（v1.1，2026-12-15 增补 §12）

本文件是控制台前端（`src/fbiwaf/webui/**`）与后端（`src/fbiwaf/internal/admin/**`）之间唯一的口径。
冻结后由青岚维护；任何变更都在 Task #1 的 Thread 发新版并注明影响面。

版本：v1.0（2026-12-14 冻结）为 §0–§11；v1.1（2026-12-15）不改已有行为，只新增 §12（对照表 §四 的 8 项契约缺口）并在 §0 状态码表补 422 一行。

---

## 0. 通用约定

- 入口：`GET /`（单页控制台）、`GET /static/*`（静态资源）；API 全部在 `/api/` 下。
- 认证：HTTP Basic（`Authorization: Basic base64(user:pass)`）。`GET /healthz` 免认证。
- 失败：HTTP 4xx/5xx，响应体是 **纯文本中文原因**（`text/plain; charset=utf-8`），前端直接展示。
- 成功：`application/json; charset=utf-8`，字段名小写下划线。
- 写请求：`Content-Type: application/json`，请求体 ≤ 1 MiB；未知字段会被拒绝（400）。
- 所有写操作成功后立即生效并落盘到配置文件，无需重启。
- 认证失败累计 10 次/分钟 → 429 + `Retry-After`。
- 审计日志里会记录每个写操作（`site=admin`）。

状态码约定：

| 码 | 含义 |
|---|---|
| 200 | 成功 |
| 400 | 参数非法 / JSON 不合法 / 未知字段 |
| 401 | 未认证 |
| 403 | 来源 IP 不在 `admin.management_allowed_cidr` |
| 404 | 资源不存在 |
| 409 | 冲突（站点 id 重复、订阅版本不存在） |
| 422 | 语义校验失败（字段类型/枚举/范围合法，但业务规则不通过；见 §12） |
| 429 | 认证失败过多 |
| 500 | 内部错误（详情只进进程日志） |

---

## 1. 总览

### GET /api/overview

```json
{
  "version": "1.1.0",
  "uptime_s": 3120,
  "mode": "block",
  "sites": 2,
  "rules": {"rules": 84, "chained": 2, "gated": 71, "disabled": 1, "files": ["10-protocol.conf"], "errors": [], "loaded_at": 1797257000},
  "traffic": {"total": 12033, "blocked": 314, "passed": 11719},
  "cc": {"limited": 12, "banned": 3, "challenge_passed": 88, "tracked_ips": 41}
}
```

### GET /api/system

```json
{"cpu_pct": 37.5, "mem_rss_mb": 96.2, "goroutines": 214, "uptime_s": 3120,
 "qps_1m": 812.4, "open_conns": 33, "load1": 1.42, "disk_free_mb": 38211}
```

---

## 2. 站点

站点对象（与 `config.Site` 同构）：

```json
{
  "id": "demo", "name": "demo.local", "domains": ["demo.local"],
  "upstream": "http://127.0.0.1:9000", "mode": "block",
  "whitelist": ["/health"],
  "ssl": {"cert_file": "", "key_file": "", "backend_tls_insecure": true},
  "dynamic": false, "link_crypt": false, "tamper": false, "tamper_glob": [],
  "cc": {"enabled": true, "rps": 100, "burst": 200, "window_sec": 10,
         "challenge": true, "challenge_ttl": 1800, "bot_verify": false, "auto_ban_sec": 600},
  "tags": ["demo"]
}
```

| 方法 | 路径 | 入参 | 出参 |
|---|---|---|---|
| GET | `/api/sites` | – | `{"sites":[Site]}` |
| POST | `/api/sites` | Site | `{"status":"created","id":"demo"}`；id 重复 → 409 |
| GET | `/api/sites/{id}` | – | Site；不存在 → 404 |
| PUT | `/api/sites/{id}` | Site（id 可省略，以路径为准） | `{"status":"saved"}` |
| DELETE | `/api/sites/{id}` | – | `{"status":"deleted"}`；最后一个站点 → 400 |
| POST | `/api/sites/{id}/toggle` | `{"field":"dynamic\|link_crypt\|tamper\|cc","value":true}` | `{"status":"saved","field":"dynamic","value":true}` |

约束：`upstream` 必须是 http/https；`domains` 全站唯一；`id` 只允许 `[A-Za-z0-9_.-]`，长度 1–64。

---

## 3. 规则

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/rules` | `{"rules":N,"chained":N,"gated":N,"disabled":N,"files":[...],"errors":[...],"loaded_at":ts}` |
| GET | `/api/rules/items?q=&file=&limit=500` | 规则明细数组（见下） |
| POST | `/api/rules/disable` | `{"id":"101006"}` → `{"status":"disabled","id":"101006"}` |
| POST | `/api/rules/enable` | `{"id":"101006"}` → `{"status":"enabled","id":"101006"}` |
| POST | `/api/rules/reload` | 从磁盘重读规则文件 → `{"status":"reloaded","rules":84}` |
| POST | `/api/rules/validate` | `{"text":"SecRule ARGS ..."}` → `{"ok":true,"rules":1,"errors":[]}` |
| GET | `/api/rules/files` | `[{"path":"...","name":"10-protocol.conf","size":1234,"mod_time":"..."}]` |
| PUT | `/api/rules/file` | `{"path":"...","content":"..."}` → `{"status":"saved","rules":85}`；只允许 `rules/**` 下、≤ 8 MiB |

规则明细：

```json
{"id":"101006","file":"20-attack.conf","line":42,"phase":2,
 "vars":"ARGS|REQUEST_BODY","op":"@rx","arg":"(?i)union\\s+select",
 "msg":"SQL 注入：联合查询","severity":"CRITICAL","disabled":false}
```

停用状态持久化在 `config.rules.disabled`（id 数组），重启后仍生效。

---

## 4. 黑白名单（ACL）

### GET /api/acl → `{"acl":{...}}`，结构与 `config.ACL` 同构

```json
{"ip_blacklist":["1.2.3.4","10.0.0.0/8"],"ip_whitelist":[],"country_block":[],"country_allow":[],
 "ua_blacklist":["masscan"],"method_deny":["TRACE"],"path_blacklist":["/.git/"],"honeypots":["/.fbiwaf/honeypot"]}
```

### PUT /api/acl

请求体形如 `{"acl":{...}}`（整表替换，不做增量合并）。校验：IP/CIDR 必须合法、UA 条目非空、方法限 3–16 个大写字母。
出参：`{"status":"saved"}`。生效方式：热重载，立即作用于新请求。

---

## 5. CC / 人机验证

CC 对象同 `config.CC`。`scope=global` 改全局默认，`scope=site` 改指定站点。

| 方法 | 路径 | 入参 | 出参 |
|---|---|---|---|
| GET | `/api/cc` | – | `{"global":CC,"sites":[{"id":"demo","cc":CC}]}` |
| PUT | `/api/cc` | `{"scope":"global\|site","site_id":"demo","cc":CC}` | `{"status":"saved"}` |
| GET | `/api/cc/bans` | – | `{"bans":[{"ip":"1.2.3.4","until":"2026-12-14T23:00:00+08:00","site":"*"}]}` |
| POST | `/api/cc/ban` | `{"ip":"1.2.3.4","seconds":600}` | `{"status":"banned","ip":"1.2.3.4","seconds":600}` |
| POST | `/api/cc/unban` | `{"ip":"1.2.3.4"}` | `{"status":"unbanned"}` |

`bot_verify=true` 时超限请求返回 429 挑战页；`challenge=true` 时启用一次性令牌校验。

---

## 6. 防护开关与引擎阈值

### GET /api/defense

```json
{"mode":"block",
 "rules":{"semantic":true,"audit_only":false,"paranoia":2,
          "inbound_threshold":5,"outbound_threshold":4,
          "body_limit":1048576,"max_body_scan":1048576}}
```

### PUT /api/defense

请求体为上面 `mode` + `rules` 的任意子集（`{"mode":"monitor"}` 或 `{"rules":{"paranoia":3}}`）。
出参 `{"status":"saved"}`；非法值 400。语义引擎开关即 `rules.semantic`，`audit_only=true` 对应 `SecRuleEngine DetectionOnly`。

---

## 7. 审计

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/events?n=200&site=&action=&ip=&q=&since=` | `{"events":[Event]}`，n ≤ 1000，新到旧 |
| GET | `/api/audit/stats` | `{"files":[{"name":"audit-2026-12-14.log","size":1234}],"total":12033,"dropped":0}` |
| GET | `/api/audit/export?format=jsonl\|csv&since=&until=&site=&action=` | 文件流（`Content-Disposition: attachment`），上限 100 万条 |

Event 结构见 `internal/audit.Event`（`time/site/client_ip/method/uri/status/action/score/rule_id/msg/types/ua/latency_ms`）。

---

## 8. 账户

| 方法 | 路径 | 入参 | 出参 |
|---|---|---|---|
| POST | `/api/password` | `{"old":"...","new":"..."}` | `{"status":"changed"}`；旧密码错 → 400；新密码 <12 位或弱口令 → 400 |

密码以 bcrypt(cost=12) 落盘，明文不落盘、不回显。

---

## 9. 规则订阅与在线更新

### 9.1 订阅源清单（manifest）规范

订阅源返回 `application/json`：

```json
{
  "version": "2026.12.14-1",
  "generatedAt": "2026-12-14T12:00:00Z",
  "channel": "stable",
  "items": [
    {"id":"rules-20-attack","kind":"rules","url":"rules/20-attack.conf","sha256":"<hex64>","size":2048},
    {"id":"semantic-features","kind":"semantic","url":"semantic/features.json","sha256":"<hex64>","size":5120},
    {"id":"challenge-pool","kind":"challenge","url":"challenge/pool.json","sha256":"<hex64>","size":1024},
    {"id":"ip-lists","kind":"lists","url":"lists/ip.json","sha256":"<hex64>","size":4096}
  ],
  "signature": "<base64 Ed25519 签名，对去掉 signature 字段后的规范化 JSON 字节签名>"
}
```

- `kind` 取值：`rules`（SecRule 文件）、`semantic`（语义特征集）、`challenge`（人机验证题库）、`lists`（IP/UA/URL 黑白名单）。
- `url` 为相对路径时以清单 URL 为基准解析；`file:///abs/path` 与本地绝对路径必须支持（离线闭环验证）。
- 每个条目下载后校验 `sha256` 与 `size`，不一致即整批放弃。
- 源配置了 `public_key` 时校验 `signature`，未配置则只校验 sha256（仅限可信内网源）。

### 9.2 接口

| 方法 | 路径 | 入参 | 出参 |
|---|---|---|---|
| GET | `/api/subscribe` | – | 见下 |
| PUT | `/api/subscribe` | `{"enabled":true,"channel":"stable","auto_apply":true,"sources":[{"name":"official","url":"https://.../manifest.json","public_key":"<b64>","enabled":true,"interval_sec":3600}]}` | `{"status":"saved"}` |
| POST | `/api/subscribe/check` | `{"source":"official"}`（省略 source 表示全部） | `{"updated":true,"version":"2026.12.14-1","items":4}` |
| POST | `/api/subscribe/apply` | `{"version":"2026.12.14-1"}` | `{"status":"applied","version":"...","rules":85}` |
| POST | `/api/subscribe/rollback` | `{"to":"2026.12.13-2"}` | `{"status":"rolled_back","version":"..."}` |

`GET /api/subscribe` 返回：

```json
{
  "enabled": true, "channel": "stable", "auto_apply": true,
  "sources": [{"name":"official","url":"https://.../manifest.json","enabled":true,"interval_sec":3600,"public_key_set":true}],
  "installed": {"version":"2026.12.14-1","applied_at":"2026-12-14T22:40:00+08:00","items":4},
  "history": [{"version":"2026.12.13-2","applied_at":"..."}],
  "last_check": "2026-12-14T22:39:00+08:00",
  "last_error": ""
}
```

---

## 10. 自测

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | `/api/test` | 内置 16 条载荷 → `{"cases":[{"name","expected","hit","score","rule"}]}` |
| POST | `/api/selftest` | 全量自检（规则/语义/CC/订阅/manifest 校验），返回 `{"passed":N,"failed":N,"cases":[...]}` |

---

## 11. 前端页面 ↔ 接口映射（知微按此接）

| 页面 | 路由 | 接口 |
|---|---|---|
| 总览 | `#/dash` | `/api/overview`、`/api/system`、`/api/events?n=12` |
| 站点 | `#/sites` | `/api/sites`（增删改查）、`/api/sites/{id}/toggle` |
| 规则 | `#/rules` | `/api/rules`、`/api/rules/items`、disable/enable、reload、validate、files |
| 名单 | `#/acl` | `/api/acl` |
| CC | `#/cc` | `/api/cc`、`/api/cc/bans`、ban/unban |
| 防护 | `#/defense` | `/api/defense` |
| 审计 | `#/audit` | `/api/events`、`/api/audit/stats`、`/api/audit/export` |
| 订阅 | `#/subscribe` | `/api/subscribe`、check/apply/rollback |
| 设置 | `#/settings` | `/api/config`、`/api/password` |
| 自测 | `#/test` | `/api/test`、`/api/selftest` |

前端约束：不得引入外部 CDN 资源（CSP `default-src 'self'`）；所有渲染走 `textContent`，禁止把接口字段直接 `innerHTML`。

---

## 12. 契约缺口 8 项（v1.1，2026-12-15 增补）

本节对应 `docs/WebUI-功能对照表.md` §四 的 8 项契约缺口，逐项给出正式契约。**除每节「现状」里注明已实现的部分外，这些端点/方法在后端尚未实现（2026-12-15 实测：管理面 mux `admin.go:84-120` 中没有 `/api/captcha`、`/api/authn`、`/api/approvals`、`/api/pages`、`/api/certs`、`/api/rules/custom` 的注册）；本节是给实现与前端的唯一口径。**

### 12.0 本节通用约定

- **鉴权**：全部走管理面的 `s.auth(...)`（`src/fbiwaf/internal/admin/admin.go:186-214`，注册方式同 `admin.go:84-120`），即 §0 的 HTTP Basic（请求头 `Authorization: Basic base64(user:pass)`）。未认证/凭据错误 401（带 `WWW-Authenticate: Basic realm="FBI-WAF Console", charset="UTF-8"`），来源 IP 不在 `admin.management_allowed_cidr` 时 403，认证失败 10 次/分钟 → 429 + `Retry-After`。本组不引入任何新的会话/Token 方式。
- **成功**：`application/json; charset=utf-8`。**失败**：沿用 §0 的 `text/plain; charset=utf-8` 中文原因，**不是 JSON**。每条的「失败示例」都按这个体例。
- **JSON 写请求**：`Content-Type: application/json`，请求体 ≤ 1 MiB（`admin.go:154` 的 `MaxBytesReader`）；未知字段 400；有请求体而 `Content-Type` 不是 JSON → 415（`admin.go:146-153`）。**唯一例外**：§12.7 的证书上传是 `multipart/form-data`。
- **状态码**：沿用 §0，并新增 `422`——字段名/类型/枚举/范围合法，但业务语义不通过（各条「错误码」逐项写适用条件）。
- **生效与审计**：所有写操作成功后立即生效并落盘，审计 `site=admin`（§0）。
- 本节引用的代码行号以 2026-12-15 21:30 的盘面为准。

**通用失败响应形状**：

```http
HTTP/1.1 422 Unprocessable Entity
Content-Type: text/plain; charset=utf-8

缺少 score：action=score 时必填
```

### 12.1 防护报告 PDF：`POST /api/audit/export`（扩展）

**用途**：按时间区间生成防护报告（PDF）或导出任务句柄（jsonl / csv）。

**现状（已有实现，不要改坏）**：`GET /api/audit/export` 已注册（`admin.go:111`），实现在 `api_extra.go:1001-1035`：只接受 GET（`:1002`）；`format` 缺省 `jsonl`，只允许 `jsonl`/`csv`（`:1006-1013`）；jsonl 用 `application/x-ndjson; charset=utf-8`、csv 用 `text/csv; charset=utf-8`，都带 `Content-Disposition: attachment; filename="fbiwaf-audit-<时间>.<扩展名>"`（`:1014-1023`）；过滤参数 `site/action/ip/q/score_only/since/until`（`:1024-1034`）；最多 1,000,000 条（`:1034`）。

**鉴权**：Basic（§12.0）。

**请求**：`POST /api/audit/export`，`Content-Type: application/json`。

| 字段 | 类型 | 必填 | 取值 / 默认 | 说明 |
|---|---|---|---|---|
| `format` | string | 是 | `jsonl` \| `csv` \| `pdf`；无默认 | POST 必须显式给；省略 400 |
| `from` | string | 是 | RFC3339，例如 `2026-12-01T00:00:00+08:00` | 区间起；映射到旧过滤器的 `since` |
| `to` | string | 是 | RFC3339，必须晚于 `from` | 区间止；映射到旧过滤器的 `until` |
| `site` | string | 否 | 默认 `""`（全部站点） | 站点 id；不存在 → 422 |
| `lang` | string | 否 | `zh` \| `en`，默认 `zh` | 只对 `pdf` 生效；jsonl/csv 忽略（但取值仍须合法） |

**响应**：

- `format=pdf`：`200`，`Content-Type: application/pdf`，`Content-Disposition: attachment; filename="fbiwaf-report-<from>-<to>.pdf"`，响应体为 PDF 二进制。
- `format=jsonl` 或 `csv`：`200`，`application/json; charset=utf-8`，响应体两个字段：

| 字段 | 类型 | 含义 |
|---|---|---|
| `job_id` | string | 本次导出任务 id，例如 `exp-20261215-0001` |
| `url` | string | 同源相对下载地址；GET 它（同样要 Basic）得到与旧 GET 相同格式的文件流；形如 `/api/audit/export?format=csv&since=<from>&until=<to>&site=<site>` |

**示例（csv 任务句柄）**：

```http
POST /api/audit/export HTTP/1.1
Authorization: Basic <base64(admin:密码)>
Content-Type: application/json

{"format":"csv","from":"2026-12-01T00:00:00+08:00","to":"2026-12-15T00:00:00+08:00","site":"demo","lang":"zh"}
```

```json
{"job_id":"exp-20261215-0001","url":"/api/audit/export?format=csv&since=2026-12-01T00%3A00%3A00%2B08%3A00&until=2026-12-15T00%3A00%3A00%2B08%3A00&site=demo"}
```

**示例（pdf）**：

```http
POST /api/audit/export HTTP/1.1
Content-Type: application/json

{"format":"pdf","from":"2026-12-01T00:00:00+08:00","to":"2026-12-15T00:00:00+08:00","site":"demo","lang":"zh"}
```

```http
HTTP/1.1 200 OK
Content-Type: application/pdf
Content-Disposition: attachment; filename="fbiwaf-report-2026-12-01-2026-12-15.pdf"

<PDF 二进制>
```

**错误码**：

| 码 | 触发条件 | 示例原因（响应体，text/plain） |
|---|---|---|
| 400 | JSON 不合法 / 未知字段 / 缺 `format`、`from`、`to` / `format` 不在枚举 / `from`、`to` 不是 RFC3339 / `lang` 不在枚举 / `site` 类型错 | `format 必须是 jsonl、csv 或 pdf` |
| 401 | 未认证或凭据错误 | `Unauthorized` |
| 403 | 来源 IP 不在 `admin.management_allowed_cidr` | `Forbidden` |
| 404 | 不适用（无路径资源） | — |
| 409 | 不适用（无版本/并发冲突） | — |
| 413 | 请求体超过 1 MiB | `请求体超过 1 MiB` |
| 415 | 有请求体但 `Content-Type` 不是 `application/json` | `Content-Type 必须是 application/json` |
| 422 | `to` 不晚于 `from`；`site` 不存在 | `to 必须晚于 from` |
| 429 | 认证失败 10 次/分钟 | `认证失败次数过多，请稍后再试` |

**失败示例**：

```http
HTTP/1.1 422 Unprocessable Entity
Content-Type: text/plain; charset=utf-8

to 必须晚于 from
```

**兼容性**：GET 的格式、响应头、过滤参数、1,000,000 条上限一律不变；POST 是在同一路径上新增的方法，旧 GET 的对外行为不变。POST 的 jsonl/csv 返回 `{job_id,url}`，与旧 GET 直接回文件流不同——两者并存，前端要文件流时用 `url`。`from`/`to` 是 POST 的新参数名，等价映射到旧 GET 的 `since`/`until`（时间解析沿用 `api_extra.go:988-999`）。POST 与 GET 共用同一导出实现（`s.rt.Log().Export`，`api_extra.go:1024`）。

### 12.2 人机验证：`/api/captcha`

**用途**：配置挑战策略、查看通过率统计（对应页面 #11 `#/captcha`）。

**现状**：路由未注册（后端未实现），本契约为新建约定；`admin.go:84-120` 未注册 `/api/captcha` 与 `/api/captcha/stats`。§5 的 `/api/cc`（`challenge`、`challenge_ttl`、`bot_verify`）是站点级 CC 开关，与本组并存、**现有行为不变**（`/api/cc` 注册在 `admin.go:105`、实现在 `api_extra.go:470`；管理面鉴权 `admin.go:186-214` 不变）。

**12.2.1 `GET /api/captcha`**

- 鉴权 Basic。请求无参数。
- 响应 `200`：

| 字段 | 类型 | 含义 / 范围 | 首次保存前默认值 |
|---|---|---|---|
| `enabled` | bool | 人机验证总开关 | `false` |
| `mode` | string | `builtin` \| `turnstile` \| `recaptcha` | `builtin` |
| `difficulty` | int | 1–5（越难越大） | `3` |
| `ttl` | int | 挑战有效期，秒，30–86400 | `300` |
| `pass_window` | int | 通过后的免挑战窗口，秒，1–86400 | `60` |

示例：

```http
GET /api/captcha HTTP/1.1
Authorization: Basic <base64(admin:密码)>
```

```json
{"enabled":true,"mode":"builtin","difficulty":3,"ttl":300,"pass_window":60}
```

**12.2.2 `PUT /api/captcha`**

- 鉴权 Basic。请求体 `application/json`，**整份替换**：五个字段全部必填，未知字段 400。

| 字段 | 类型 | 必填 | 取值 |
|---|---|---|---|
| `enabled` | bool | 是 | `true` \| `false` |
| `mode` | string | 是 | `builtin` \| `turnstile` \| `recaptcha` |
| `difficulty` | int | 是 | 1–5 |
| `ttl` | int | 是 | 30–86400（秒） |
| `pass_window` | int | 是 | 1–86400（秒） |

- 响应 `200`：`{"status":"saved"}`；随后 `GET /api/captcha` 返回新值。
- 示例请求：

```json
{"enabled":true,"mode":"builtin","difficulty":4,"ttl":600,"pass_window":120}
```

```json
{"status":"saved"}
```

**12.2.3 `GET /api/captcha/stats?window=1h`**

- 鉴权 Basic。
- 查询参数：`window`，string，可选，默认 `1h`；格式 `^[0-9]+(s|m|h|d)$`，范围 60 秒–30 天；非法 → 400。
- 响应 `200`：

| 字段 | 类型 | 含义 |
|---|---|---|
| `challenges` | int | 窗口内下发的挑战次数 |
| `passes` | int | 窗口内通过次数 |
| `fails` | int | 窗口内失败次数 |

- 统计口径：按事件发生时间落在 `now - window` 与 `now` 之间计数；三个数均 ≥ 0；进程重启后从 0 开始计（内存计数）。
- 示例：`GET /api/captcha/stats?window=1h` →

```json
{"challenges":1200,"passes":1104,"fails":96}
```

**错误码（三个接口共用）**：

| 码 | 触发条件 | 示例原因（响应体，text/plain） |
|---|---|---|
| 400 | JSON 不合法 / 未知字段 / 缺必填 / 类型错 / `mode` 不在枚举 / `difficulty` 不在 1–5 / `ttl` 或 `pass_window` 越界 / `window` 格式或范围非法 | `difficulty 必须是 1–5 的整数` |
| 401 | 未认证或凭据错误 | `Unauthorized` |
| 403 | 来源 IP 不在 `admin.management_allowed_cidr` | `Forbidden` |
| 404 | 不适用（无路径资源） | — |
| 409 | 不适用（无 revision/并发写） | — |
| 422 | 不适用（本组校验都归 400） | — |
| 429 | 认证失败 10 次/分钟 | `认证失败次数过多，请稍后再试` |

**失败示例**：

```http
HTTP/1.1 400 Bad Request
Content-Type: text/plain; charset=utf-8

difficulty 必须是 1–5 的整数
```

**兼容性**：全新路径，不影响 §5 `/api/cc` 的挑战页行为（`bot_verify=true` 超限仍按 §5 返回 429 挑战页）与 `challenge_ttl`；本组只负责策略配置与统计。

### 12.3 身份认证：`/api/authn`

**用途**：配置被保护站点的访问者身份认证（本地账号 / OIDC / SAML）与 MFA、会话时长，查看登录日志。

**现状**：路由未注册（后端未实现），本契约为新建约定；mux 无 `/api/authn` 注册。已有的 `GET /api/overview`（`admin.go:87` 注册）不变。**注意**：本节讲的是被保护站点的用户登录，不是管理面自己的 Basic 认证（§0，`admin.go:186-214`）；管理面认证方式不变。

**12.3.1 `GET /api/authn`**

- 鉴权 Basic。请求无参数。
- 响应 `200`：

| 字段 | 类型 | 含义 |
|---|---|---|
| `enabled` | bool | 站点身份认证总开关 |
| `providers` | array\<Provider\> | 身份源列表，可为 `[]` |
| `require_mfa` | bool | 是否强制 MFA |
| `session_ttl` | int | 会话有效期，秒，60–604800 |

`Provider` 对象：

| 字段 | 类型 | 含义 / 取值 |
|---|---|---|
| `name` | string | 身份源名，1–64 字符，`^[A-Za-z0-9_.-]+$`，同一列表内唯一 |
| `type` | string | `local` \| `oidc` \| `saml` |
| `issuer` | string | 签发者 URL（`type=oidc\|saml` 时必填；`local` 时为 `""`） |
| `client_id` | string | 客户端 id（`type=oidc\|saml` 时必填；`local` 时为 `""`） |
| `secret_ref` | string | **密钥引用名**，如 `env:FBIWAF_OIDC_SECRET`、`file:/etc/fbiwaf/oidc.secret`（`type=oidc\|saml` 时必填）；不是明文密钥，任何响应不回显明文 |

首次保存前默认：`{"enabled":false,"providers":[],"require_mfa":false,"session_ttl":3600}`。

示例：

```json
{"enabled":true,"providers":[{"name":"corp-oidc","type":"oidc","issuer":"https://sso.example.com","client_id":"fbiwaf","secret_ref":"env:FBIWAF_OIDC_SECRET"},{"name":"local","type":"local","issuer":"","client_id":"","secret_ref":""}],"require_mfa":true,"session_ttl":3600}
```

**12.3.2 `PUT /api/authn`**

- 鉴权 Basic。请求体 `application/json`，**整份替换**：`enabled`、`providers`、`require_mfa`、`session_ttl` 四个字段全部必填，未知字段 400。

| 字段 | 类型 | 必填 | 取值 / 默认 | 说明 |
|---|---|---|---|---|
| `enabled` | bool | 是 | `true` \| `false` | 总开关 |
| `providers` | array\<Provider\> | 是 | `[]` 允许（仅 `enabled=false` 时）；`enabled=true` 时至少 1 项 | 每项见 12.3.1 的 Provider 表：`name`、`type` 必填；`type=oidc` 或 `saml` 时 `issuer`、`client_id`、`secret_ref` 必填；`type=local` 时后三项可省略或空串 |
| `require_mfa` | bool | 是 | `true` \| `false` | 强制 MFA |
| `session_ttl` | int | 是 | 60–604800（秒），首次保存前默认 3600 | 会话有效期 |

- 响应 `200`：`{"status":"saved"}`。
- 示例请求：

```json
{"enabled":true,"providers":[{"name":"corp-oidc","type":"oidc","issuer":"https://sso.example.com","client_id":"fbiwaf","secret_ref":"env:FBIWAF_OIDC_SECRET"}],"require_mfa":true,"session_ttl":3600}
```

```json
{"status":"saved"}
```

**12.3.3 `GET /api/authn/logs?n=200`**

- 鉴权 Basic。
- 查询参数：`n`，int，可选，默认 `200`，范围 1–1000；非法 → 400。
- 响应 `200`：`{"logs":[LoginLog...]}`，新到旧，空时 `[]`（不是 `null`）。

`LoginLog`：

| 字段 | 类型 | 含义 / 取值 |
|---|---|---|
| `ts` | string | 登录时间，RFC3339 |
| `user` | string | 登录用户名 |
| `ip` | string | 客户端 IP |
| `result` | string | `success` \| `fail` \| `blocked`（成功 / 凭据或 MFA 校验失败 / 被策略拒绝） |

示例：

```json
{"logs":[{"ts":"2026-12-15T21:02:11+08:00","user":"alice","ip":"203.0.113.9","result":"success"},{"ts":"2026-12-15T21:01:52+08:00","user":"bob","ip":"198.51.100.7","result":"fail"}]}
```

**错误码**：

| 码 | 触发条件 | 示例原因（响应体，text/plain） |
|---|---|---|
| 400 | JSON 不合法 / 未知字段 / 缺必填 / 类型错 / `type` 不在枚举 / `session_ttl` 越界 / `n` 不在 1–1000 / `name` 格式错 | `session_ttl 必须是 60–604800 的整数` |
| 401 | 未认证或凭据错误 | `Unauthorized` |
| 403 | 来源 IP 不在 `admin.management_allowed_cidr` | `Forbidden` |
| 404 | 不适用（无路径资源） | — |
| 409 | 不适用（无 revision/并发写） | — |
| 422 | `enabled=true` 但 `providers` 为空；`type=oidc\|saml` 缺 `issuer`/`client_id`/`secret_ref`；`name` 在列表内重复；`secret_ref` 指向的密钥无法解析 | `providers 为空时 enabled 不能为 true` |
| 429 | 认证失败 10 次/分钟 | `认证失败次数过多，请稍后再试` |

**失败示例**：

```http
HTTP/1.1 422 Unprocessable Entity
Content-Type: text/plain; charset=utf-8

providers 为空时 enabled 不能为 true
```

**兼容性**：全新路径。`GET /api/overview`（`admin.go:87` 注册、`admin.go:267` 起实现）、管理面 Basic 认证（`admin.go:186-214`）、§5 CC 的 `challenge_ttl` 都不受影响；`session_ttl` 是本组的新会话设置，与 CC 挑战无关。

### 12.4 审批记录：`/api/approvals`

**用途**：查看变更审批单、执行通过/拒绝（对应页面 #13 `#/approve`）。

**现状**：路由未注册（后端未实现），本契约为新建约定；`admin.go:84-120` 的 mux 无 `/api/approvals` 注册（审批流后端尚未实现）。审批单由服务端在受控变更（规则、站点、配置）进入待审批状态时生成；**本卡不定义新建审批单的接口**（清单里没有创建路径）；现有规则（§3）、站点（§2）、配置（§12.8）接口的行为不变。

`Approval` 对象：

| 字段 | 类型 | 含义 / 取值 |
|---|---|---|
| `id` | string | 审批单 id，服务端生成，形如 `apr-20261215-0001` |
| `type` | string | `rule_change` \| `site_change` \| `config_change` |
| `payload` | object | 待审批的变更内容（JSON 对象；结构随 `type`，原样返回） |
| `requester` | string | 申请人 |
| `reason` | string | 申请理由 |
| `status` | string | `pending` \| `approved` \| `rejected` \| `rolled_back` |
| `created_at` | string | 创建时间，RFC3339 |
| `decided_by` | string | 审批人（Basic 用户名）；`pending` 时为 `""` |

**12.4.1 `GET /api/approvals`**

- 鉴权 Basic。
- 查询参数（全部可选）：`status`（枚举同上）；`type`（枚举同上）；`limit`（int，1–1000，默认 200）。未知枚举/越界 → 400。
- 响应 `200`：`{"approvals":[Approval...]}`，新到旧，空时 `[]`。
- 示例：

```json
{"approvals":[{"id":"apr-20261215-0001","type":"rule_change","payload":{"rule_id":"101006","enabled":false},"requester":"alice","reason":"误报，先停用","status":"pending","created_at":"2026-12-15T20:10:00+08:00","decided_by":""}]}
```

**12.4.2 `POST /api/approvals/{id}/approve` 与 `POST /api/approvals/{id}/reject`**

- 鉴权 Basic。路径参数 `id` 为审批单 id。
- 请求体 `application/json`（approve 可省略请求体或 `{}`）：

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `reason` | string | `reject` 必填且非空；`approve` 可选 | 审批说明；只进审计日志，**不覆盖**审批单的申请理由 `reason` |

- `decided_by` 由服务端取当前 Basic 认证用户名，**不接受**请求体传入。
- 语义：approve → `status=approved`、`payload` 立即应用并落盘；reject → `status=rejected`，不做变更。`rolled_back` 是批准后的回滚操作置位，本卡不定义回滚接口。
- 响应 `200`：返回更新后的 `Approval` 对象。
- 示例：

```http
POST /api/approvals/apr-20261215-0001/approve HTTP/1.1
Content-Type: application/json

{"reason":"已核对，同意"}
```

```json
{"id":"apr-20261215-0001","type":"rule_change","payload":{"rule_id":"101006","enabled":false},"requester":"alice","reason":"误报，先停用","status":"approved","created_at":"2026-12-15T20:10:00+08:00","decided_by":"admin"}
```

**错误码**：

| 码 | 触发条件 | 示例原因（响应体，text/plain） |
|---|---|---|
| 400 | JSON 不合法 / 未知字段 / `reason` 类型错 / `reject` 缺 `reason` / 查询参数枚举或范围错 | `reject 必须填写 reason` |
| 401 | 未认证或凭据错误 | `Unauthorized` |
| 403 | 来源 IP 不在 `admin.management_allowed_cidr` | `Forbidden` |
| 404 | 审批单 `id` 不存在 | `审批单不存在` |
| 409 | 审批单已不是 `pending`（重复审批） | `审批单已处理` |
| 422 | 审批通过后 `payload` 应用失败（基础配置已变 / 校验不通过） | `变更应用失败：规则已不存在` |
| 429 | 认证失败 10 次/分钟 | `认证失败次数过多，请稍后再试` |

**失败示例**：

```http
HTTP/1.1 409 Conflict
Content-Type: text/plain; charset=utf-8

审批单已处理
```

**兼容性**：全新路径。审批通过后的变更必须仍过各分区现有校验（规则走 §3、站点走 §2、配置走 §12.8 的分组校验），审批接口本身不得绕过；写操作审计 `site=admin`。

### 12.5 拦截页面：`/api/pages`

**用途**：按站点编辑拦截页模板（对应页面 #14 `#/blocks`）。

**现状**：路由未注册（后端未实现），本契约为新建约定；`admin.go:84-120` 的 mux 无 `/api/pages` 注册。现有 `server.block_page`（`config.go:164`，`BlockPage string`）和 §5 的 CC 挑战页（注册 `admin.go:105`、实现 `api_extra.go:470`）都保持不变。

`Page` 对象：

| 字段 | 类型 | 含义 / 取值 |
|---|---|---|
| `site` | string | 站点 id，或 `*`（默认模板） |
| `template` | string | 模板正文，1–65536 字节；支持占位符 `{{ip}}`（客户端 IP）、`{{rule_id}}`（命中规则 id）、`{{request_id}}`（请求 id）；`content_type` 为 HTML 时渲染结果对变量值做 HTML 转义 |
| `status_code` | int | 拦截响应状态码，400–599，默认 `403` |
| `content_type` | string | `text/html; charset=utf-8` \| `text/plain; charset=utf-8` \| `application/json; charset=utf-8`，默认 `text/html; charset=utf-8` |
| `revision` | int | 该站点模板的版本号，从 1 起，每次成功 PUT +1（只读，响应字段） |

**12.5.1 `GET /api/pages`**

- 鉴权 Basic。请求无参数。
- 响应 `200`：`{"pages":[Page...]}`，空时 `[]`。
- 示例：

```json
{"pages":[{"site":"demo","template":"<h1>已拦截</h1><p>IP {{ip}}，规则 {{rule_id}}，请求号 {{request_id}}</p>","status_code":403,"content_type":"text/html; charset=utf-8","revision":2}]}
```

**12.5.2 `PUT /api/pages`**

- 鉴权 Basic。请求体 `application/json`：

| 字段 | 类型 | 必填 | 取值 / 默认 | 说明 |
|---|---|---|---|---|
| `site` | string | 是 | 已配置站点 id，或 `*` | 目标站点；不存在 → 422 |
| `template` | string | 是 | 1–65536 字节 | 只识别 `{{ip}}`、`{{rule_id}}`、`{{request_id}}` 三个占位符；未知占位符 → 422 |
| `status_code` | int | 否 | 400–599，默认 `403` | 越界 → 400 |
| `content_type` | string | 否 | 见 Page 表，默认 `text/html; charset=utf-8` | 不在枚举 → 400 |

- 响应 `200`：`{"status":"saved","site":"demo","revision":2}`（`revision` 为新版本号）。
- 示例：

```json
{"site":"demo","template":"<h1>已拦截</h1><p>IP {{ip}}，规则 {{rule_id}}，请求号 {{request_id}}</p>","status_code":403,"content_type":"text/html; charset=utf-8"}
```

```json
{"status":"saved","site":"demo","revision":2}
```

**错误码**：

| 码 | 触发条件 | 示例原因（响应体，text/plain） |
|---|---|---|
| 400 | JSON 不合法 / 未知字段 / 缺必填 / 类型错 / `status_code` 不在 400–599 / `content_type` 不在枚举 | `content_type 必须是 text/html; charset=utf-8、text/plain; charset=utf-8 或 application/json; charset=utf-8` |
| 401 | 未认证或凭据错误 | `Unauthorized` |
| 403 | 来源 IP 不在 `admin.management_allowed_cidr` | `Forbidden` |
| 404 | 不适用（无路径资源） | — |
| 409 | 不适用（PUT 不带 revision，无乐观锁） | — |
| 422 | `site` 不存在；`template` 为空或超过 65536 字节；未知占位符 | `未知占位符 {{user}}` |
| 429 | 认证失败 10 次/分钟 | `认证失败次数过多，请稍后再试` |

**失败示例**：

```http
HTTP/1.1 422 Unprocessable Entity
Content-Type: text/plain; charset=utf-8

未知占位符 {{user}}
```

**兼容性**：全新路径；不改变 §5 的 CC 挑战页（429）、`challenge`/`bot_verify` 字段，也不改变 §2 `Site` 与 `server.block_page`。同一站点既配置站点级模板、又存在旧 `server.block_page` 时，站点级模板优先；旧配置语义不变。

### 12.6 自定义规则：`/api/rules/custom`

**用途**：自定义规则的列表、新增、修改、删除；语法校验沿用 `POST /api/rules/validate`（对应页面 #18 `#/custom`）。

**现状**：`/api/rules/custom` 路由未注册（后端未实现），本契约为新建约定（`admin.go:84-120` 无该路径）。`POST /api/rules/validate` 已实现（`admin.go:101` 注册，实现 `api_extra.go:738-759`）：请求 `{"text":"规则文本"}`，用 `rules.ParseFile("inline.conf", body.Text)` 解析（`:752`），响应 `{"ok":bool,"rules":int,"errors":[string...]}`（`:758`），只校验不落盘（`:757`），文本 >8 MiB → 413（`:748-750`）。本接口不改变它的行为。

`CustomRule` 对象：

| 字段 | 类型 | 含义 / 取值 |
|---|---|---|
| `id` | string | 规则 id，`^[A-Za-z][A-Za-z0-9_.-]{0,63}$`，全局唯一；不能是纯数字（避免与内置规则 id 如 `101006` 冲突） |
| `name` | string | 名称，1–128 字符 |
| `phase` | string | `request` \| `response` |
| `expr` | string | 规则文本（SecRule 语法），1–65536 字节 |
| `action` | string | `block` \| `log` \| `score` |
| `score` | int | `action=score` 时必填，1–100；其他 action 可省略（默认 `0`，不评分） |
| `enabled` | bool | 是否启用，默认 `true` |
| `version` | int | 服务端维护的版本号，新建为 1，每次成功 PUT +1（PUT/DELETE 用它做乐观锁） |

**12.6.1 `GET /api/rules/custom`**

- 鉴权 Basic。请求无参数。
- 响应 `200`：`{"rules":[CustomRule...]}`，空时 `[]`。
- 示例：

```json
{"rules":[{"id":"custom-sqli-01","name":"自定义：联合查询","phase":"request","expr":"SecRule ARGS|REQUEST_BODY \"@rx (?i)union\\s+select\" \"id:custom-sqli-01,phase:2,deny,msg:'union select'\"","action":"block","score":0,"enabled":true,"version":1}]}
```

**12.6.2 `POST /api/rules/custom`**

- 鉴权 Basic。请求体 `application/json`：

| 字段 | 类型 | 必填 | 取值 / 默认 | 说明 |
|---|---|---|---|---|
| `id` | string | 是 | `^[A-Za-z][A-Za-z0-9_.-]{0,63}$`，非纯数字 | 重复 → 409 |
| `name` | string | 是 | 1–128 字符 | — |
| `phase` | string | 是 | `request` \| `response` | — |
| `expr` | string | 是 | 1–65536 字节 | 用 `/api/rules/validate` 的同一解析器校验；语法错 → 422 |
| `action` | string | 是 | `block` \| `log` \| `score` | — |
| `score` | int | 仅 `action=score` 时必填 | 1–100 | 省略且 `action=score` → 422 |
| `enabled` | bool | 否 | 默认 `true` | — |

- 响应 `200`：`{"status":"created","id":"custom-sqli-01","version":1}`。
- 示例：

```json
{"id":"custom-sqli-01","name":"自定义：联合查询","phase":"request","expr":"SecRule ARGS|REQUEST_BODY \"@rx (?i)union\\s+select\" \"id:custom-sqli-01,phase:2,deny,msg:'union select'\"","action":"block","enabled":true}
```

```json
{"status":"created","id":"custom-sqli-01","version":1}
```

**12.6.3 `PUT /api/rules/custom`**

- 鉴权 Basic。请求体 `application/json`，整条替换：

| 字段 | 类型 | 必填 | 取值 / 默认 | 说明 |
|---|---|---|---|---|
| `id` | string | 是 | 同 POST | 不存在 → 404 |
| `version` | int | 是 | 当前版本号 | 乐观锁；不等 → 409 |
| `name` | string | 是 | 1–128 字符 | — |
| `phase` | string | 是 | `request` \| `response` | — |
| `expr` | string | 是 | 1–65536 字节 | 语法校验 |
| `action` | string | 是 | `block` \| `log` \| `score` | — |
| `score` | int | 仅 `action=score` 时必填 | 1–100 | — |
| `enabled` | bool | 是 | `true` \| `false` | — |

- 响应 `200`：`{"status":"saved","id":"custom-sqli-01","version":2}`。
- 示例：

```json
{"id":"custom-sqli-01","version":1,"name":"自定义：联合查询（收紧）","phase":"request","expr":"SecRule ARGS|REQUEST_BODY \"@rx (?i)union\\s+(all\\s+)?select\" \"id:custom-sqli-01,phase:2,deny,msg:'union select'\"","action":"block","score":0,"enabled":true}
```

```json
{"status":"saved","id":"custom-sqli-01","version":2}
```

**12.6.4 `DELETE /api/rules/custom?id=<id>&version=<version>`**

- 鉴权 Basic。查询参数：`id`（string，必填）、`version`（int，必填，乐观锁）。缺任一 → 400。
- 响应 `200`：`{"status":"deleted","id":"custom-sqli-01"}`。
- 示例：

```http
DELETE /api/rules/custom?id=custom-sqli-01&version=2 HTTP/1.1
Authorization: Basic <base64(admin:密码)>
```

```json
{"status":"deleted","id":"custom-sqli-01"}
```

**错误码**：

| 码 | 触发条件 | 示例原因（响应体，text/plain） |
|---|---|---|
| 400 | JSON 不合法 / 未知字段 / 缺必填 / 类型错 / `id` 格式错或为纯数字 / `name`、`expr` 长度错 / `phase`、`action` 不在枚举 / `score` 越界 / `DELETE` 缺 `id` 或 `version` | `id 必须是字母开头的 1–64 位 [A-Za-z0-9_.-]，且不能是纯数字` |
| 401 | 未认证或凭据错误 | `Unauthorized` |
| 403 | 来源 IP 不在 `admin.management_allowed_cidr` | `Forbidden` |
| 404 | PUT / DELETE 的 `id` 不存在 | `自定义规则不存在` |
| 409 | POST 的 `id` 已存在；PUT / DELETE 的 `version` 与当前版本不一致 | `version 冲突，当前为 2` |
| 422 | `expr` 语法校验不通过（同 `/api/rules/validate` 的 errors）；`action=score` 但缺 `score` | `规则语法错误：缺少 action` |
| 429 | 认证失败 10 次/分钟 | `认证失败次数过多，请稍后再试` |

**失败示例**：

```http
HTTP/1.1 422 Unprocessable Entity
Content-Type: text/plain; charset=utf-8

缺少 score：action=score 时必填
```

**兼容性**：全新精确路径，不改 §3 的路由与行为；`POST /api/rules/validate` 的请求/响应不变，POST/PUT 保存前调用同一解析器（`api_extra.go:752`）。自定义规则单独存放，`GET /api/rules`、`GET /api/rules/items` 仍只反映规则文件；内置规则的启停仍走 `/api/rules/disable|enable`。删除/停用自定义规则不影响内置规则。

### 12.7 证书管理：`/api/certs`

**用途**：上传/列出/续签/删除 TLS 证书（对应页面 #23 `#/cert`）。

**现状**：路由未注册（后端未实现），本契约为新建约定；mux 无 `/api/certs` 注册。现有站点 TLS 走 `Site.ssl.cert_file` / `key_file`（`config.go:30-34`），不变。

`Cert` 对象：

| 字段 | 类型 | 含义 / 取值 |
|---|---|---|
| `id` | string | 证书 id，服务端生成，形如 `cert-0001` |
| `domains` | string[] | 证书覆盖域名（上传时必填；响应返回） |
| `auto_renew` | bool | 是否自动续签 |
| `acme_account` | string | ACME 账户（邮箱或账户引用）；`auto_renew=true` 时必填 |
| `issuer` | string | 签发者，例如 `CN=R10, O=Let's Encrypt` |
| `not_after` | string | 到期时间，RFC3339 |
| `status` | string | `valid`（有效）\| `expiring`（≤30 天到期）\| `expired`（已过期）\| `renewing`（续签中）\| `error`（续签/加载失败） |

**12.7.1 `GET /api/certs`**

- 鉴权 Basic。请求无参数。
- 响应 `200`：`{"certs":[Cert...]}`，空时 `[]`；**不回显 `key_pem`，也不回显 `cert_pem`**（列表只需元数据）。
- 示例：

```json
{"certs":[{"id":"cert-0001","domains":["demo.local","www.demo.local"],"auto_renew":true,"acme_account":"ops@example.com","issuer":"CN=R10, O=Let's Encrypt","not_after":"2027-03-15T00:00:00Z","status":"valid"}]}
```

**12.7.2 `POST /api/certs`（`multipart/form-data`）**

这是本节唯一的 multipart 接口：`harden()` 现在要求任何带请求体的非 GET 写请求都是 `application/json`（`admin.go:146-153`）。实现时必须只对 `/api/certs` 的 POST 放行 `multipart/form-data`，其余写接口保持原限制；请求体大小上限沿用 `admin.go:154` 的 1 MiB。

| 字段 | 类型 | 必填 | 取值 / 默认 | 说明 |
|---|---|---|---|---|
| `domains` | string[] | 是 | 至少 1 个合法域名，允许 `*.` 前缀通配 | multipart 同名 part 重复多个，或单个 part 用英文逗号分隔 |
| `cert_pem` | string（PEM 文本） | 上传证书时必填 | 证书链 PEM | 与 `key_pem` 成对；仅上传模式需要 |
| `key_pem` | string（PEM 文本） | 上传证书时必填 | 私钥 PEM | 与 `cert_pem` 成对；任何响应不回显 |
| `auto_renew` | bool | 否 | 默认 `false` | multipart 文本 `true`/`false` |
| `acme_account` | string | `auto_renew=true` 时必填 | ACME 账户（邮箱或账户引用） | 自动续签必需 |

两种合法组合：**上传模式**（`cert_pem` + `key_pem` 同时给，`auto_renew` 可 `false`；若 `auto_renew=true` 还须给 `acme_account`）；**ACME 模式**（`cert_pem`、`key_pem` 都省略，`auto_renew=true` 且 `acme_account` 非空）。

- 响应 `200`：新建的 `Cert` 对象（含 `issuer`、`not_after`、`status`）。
- 示例（上传）：

```http
POST /api/certs HTTP/1.1
Authorization: Basic <base64(admin:密码)>
Content-Type: multipart/form-data; boundary=----fbiwaf

------fbiwaf
Content-Disposition: form-data; name="domains"

demo.local
------fbiwaf
Content-Disposition: form-data; name="domains"

www.demo.local
------fbiwaf
Content-Disposition: form-data; name="cert_pem"

-----BEGIN CERTIFICATE-----
...
-----END CERTIFICATE-----
------fbiwaf
Content-Disposition: form-data; name="key_pem"

-----BEGIN PRIVATE KEY-----
...
-----END PRIVATE KEY-----
------fbiwaf
Content-Disposition: form-data; name="auto_renew"

false
------fbiwaf--
```

```json
{"id":"cert-0001","domains":["demo.local","www.demo.local"],"auto_renew":false,"acme_account":"","issuer":"CN=demo.local","not_after":"2027-06-01T00:00:00Z","status":"valid"}
```

**12.7.3 `POST /api/certs/{id}/renew`**

- 鉴权 Basic。路径参数 `id`；请求体可省略或 `{}`（有体时 `application/json`）。
- 语义：立即续签（用 `acme_account` 走 ACME）；成功 200 返回更新后的 `Cert` 对象（新的 `not_after`、`status=valid`）。
- 示例响应：

```json
{"id":"cert-0001","domains":["demo.local"],"auto_renew":true,"acme_account":"ops@example.com","issuer":"CN=R10, O=Let's Encrypt","not_after":"2027-06-15T00:00:00Z","status":"valid"}
```

**12.7.4 `DELETE /api/certs/{id}`**

- 鉴权 Basic。无请求体。
- 响应 `200`：`{"status":"deleted","id":"cert-0001"}`。

**错误码（本组共用）**：

| 码 | 触发条件 | 示例原因（响应体，text/plain） |
|---|---|---|
| 400 | multipart 边界/字段格式错；缺 `domains`；`auto_renew` 不是布尔；JSON 体不合法 | `缺少 domains` |
| 401 | 未认证或凭据错误 | `Unauthorized` |
| 403 | 来源 IP 不在 `admin.management_allowed_cidr` | `Forbidden` |
| 404 | `POST /api/certs/{id}/renew` 或 `DELETE /api/certs/{id}` 的 `id` 不存在 | `证书不存在` |
| 409 | 同一 `domains` 已有证书（POST）；续签进行中（renew，`status=renewing`）；证书仍被站点引用（DELETE） | `证书正在被站点使用，请先解绑` |
| 413 | multipart 请求体超过 1 MiB | `请求体超过 1 MiB` |
| 415 | `POST /api/certs` 的 `Content-Type` 不是 `multipart/form-data` | `Content-Type 必须是 multipart/form-data` |
| 422 | `cert_pem`/`key_pem` 不是合法 PEM 或两者不匹配；证书未覆盖 `domains` 全部域名；`auto_renew=true` 缺 `acme_account`；既没有上传证书也不是 ACME 模式；该证书无 `acme_account` 不能续签 | `证书与私钥不匹配` |
| 429 | 认证失败 10 次/分钟 | `认证失败次数过多，请稍后再试` |

**失败示例**：

```http
HTTP/1.1 422 Unprocessable Entity
Content-Type: text/plain; charset=utf-8

证书与私钥不匹配
```

**兼容性**：全新路径。§2 `Site.ssl.cert_file`/`key_file` 仍是文件路径，语义不变；`harden()` 的 JSON 限制只是给本路径开 multipart 例外（见上）；上传/续签写操作审计 `site=admin`。

### 12.8 防护配置：`GET/PUT /api/config`（兼容扩展：分组模式）

**用途**：按配置分组读取/保存（`group` + `items`）、预览差异（`dry_run`）、版本乐观锁（`revision`）（对应页面 #24 `#/settings`）。

**现状（与对照表口径的差异）**：对照表 §四-8 与行 24 写「契约未定义」，但**实测 `GET/PUT /api/config` 已注册并有实现**：路由 `admin.go:91`，`handleConfig` 在 `admin.go:399-433`：
- `GET/HEAD` 返回 `redactConfig(cfg)`（`admin.go:391-397`）——整份配置，`admin.Password`、`admin.Secret`、`sync.token` 被替换成 `**redacted**`（`password.go:179` 的 `RedactedPassword`）；
- `PUT/POST` 接收**整份**配置 JSON：`config.Decode` → `CheckCredentials(c.Admin)` → `config.Save` → `rt.Reload`，返回 `{"status":"saved"}`（`admin.go:414-429`）；未知字段/校验失败 400，保存失败 500；成功没有乐观锁。

所以缺的不是 `/api/config` 这个端点，而是**分组读写 `group`/`items`、`dry_run` 差异预览、`revision` 乐观锁**的契约。本节保留旧行为，新增兼容的「分组模式」。

**模式分流规则**（关键，避免冲突）：
- `GET /api/config` **不带** `group` 查询参数 → 旧行为：整份脱敏配置（无 `revision` 字段），与 `admin.go:401-402` 一致。
- `GET /api/config?group=<g>` → 分组模式。
- `PUT /api/config` 请求体 JSON 对象**含 `group` 字段** → 分组模式；**不含 `group`** → 旧行为：整份配置保存（`config.Decode` 等，不变）。POST 同旧行为。

**允许的 group**（`config.Config` 顶层字段，`config.go:174-193`）：`server`、`rules`、`cc`、`acl`、`audit`、`geo`、`subscribe`（7 个，值都是 JSON 对象）。`admin`（凭据）、`sync`（token）、`sites`（走 §2 专用接口）、`mode`（标量，走 §6）、`version`（只读信息）**不是**合法 group，传了 → 400。

**`revision` 定义**：int，配置版本号，由服务端维护并随配置持久化（重启不归零），初始为 1；每次成功的配置写入（分组 PUT `dry_run=false`、旧整份 PUT/POST）后 +1。

**12.8.1 `GET /api/config?group=<g>`**

- 鉴权 Basic。查询参数 `group` 必填，取值见上。非法 → 400。
- 响应 `200`：

| 字段 | 类型 | 含义 |
|---|---|---|
| `group` | string | 回显分组名 |
| `items` | object | 该分组当前值（k/v map；键为该分组 struct 的 json 字段名，值类型同 `config`） |
| `revision` | int | 当前配置版本号 |

- 示例：`GET /api/config?group=cc` →

```json
{"group":"cc","items":{"enabled":true,"rps":100,"burst":200,"window_sec":10,"challenge":true,"challenge_ttl":1800,"bot_verify":true,"auto_ban_sec":600},"revision":7}
```

**12.8.2 `PUT /api/config`（分组模式）**

- 鉴权 Basic。请求体 `application/json`：

| 字段 | 类型 | 必填 | 取值 / 默认 | 说明 |
|---|---|---|---|---|
| `group` | string | 是 | 7 个允许分组之一 | 非法 → 400 |
| `items` | object | 是 | k/v map；键必须是该分组内的字段名，值类型同 `config` | **部分更新**：只覆盖 `items` 中给出的键，未给出的键保持原值；未知键 → 400 |
| `dry_run` | bool | 否 | 默认 `false` | `true`：只算 `diff`，不落盘、不生效、`revision` 不变 |
| `revision` | int | 是 | 必须等于当前 `revision` | 乐观锁；不相等 → 409 |

- 响应 `200`：

| 字段 | 类型 | 含义 |
|---|---|---|
| `diff` | array\<{field: string, old: any, new: any}\> | 本次（或 dry_run 预览的）变更字段列表；无变化时 `[]` |
| `revision` | int | `dry_run=false` 保存后的新版本号；`dry_run=true` 时是未变的当前版本号 |

- 示例（dry_run 预览）：

```http
PUT /api/config HTTP/1.1
Content-Type: application/json

{"group":"cc","items":{"rps":120,"burst":240},"dry_run":true,"revision":7}
```

```json
{"diff":[{"field":"rps","old":100,"new":120},{"field":"burst","old":200,"new":240}],"revision":7}
```

- 示例（真实保存）：

```json
{"group":"cc","items":{"rps":120,"burst":240},"dry_run":false,"revision":7}
```

```json
{"diff":[{"field":"rps","old":100,"new":120},{"field":"burst","old":200,"new":240}],"revision":8}
```

**错误码**：

| 码 | 触发条件 | 示例原因（响应体，text/plain） |
|---|---|---|
| 400 | JSON 不合法 / 未知字段 / 缺 `group`、`items`、`revision` / 未知 group / `items` 含未知键或类型错 / `dry_run` 不是布尔 / `revision` 不是整数 | `未知 group：admin` |
| 401 | 未认证或凭据错误 | `Unauthorized` |
| 403 | 来源 IP 不在 `admin.management_allowed_cidr` | `Forbidden` |
| 404 | 不适用（无路径资源） | — |
| 409 | `revision` 与当前版本不一致（含 `dry_run=true` 时的预览） | `revision 冲突，当前为 8` |
| 422 | 合并 `items` 后整体配置校验不通过（如 `rules.paranoia` 越界） | `配置无效：rules.paranoia 必须在 0–4 之间` |
| 429 | 认证失败 10 次/分钟 | `认证失败次数过多，请稍后再试` |

**失败示例**：

```http
HTTP/1.1 409 Conflict
Content-Type: text/plain; charset=utf-8

revision 冲突，当前为 8
```

**兼容性**：不带 `group` 的 `GET /api/config`（整份脱敏）与 `PUT/POST /api/config`（整份替换、返回 `{"status":"saved"}`）一律保留；`config.Decode` 的未知字段 400、`CheckCredentials` 的 400、保存失败 500 都不变（`admin.go:414-429`）。新旧写共享同一个 `revision`：旧整份保存成功也 +1，但旧响应体不变。`dry_run=true` 不落盘、不生效、不改 `revision`，仅返回 `diff` 与当前版本号。`items` 为部分更新（merge），未给出的键保持原值。

---

## 13. v1.1 变更记录（2026-12-15）

- 新增 §12（12.0–12.8）：对照表 §四 的 8 项契约缺口的正式契约。
- §0 状态码表新增 422 行；§0–§11 其余内容与 v1.0 相同。
- §11 的「设置」行已有 `/api/config`、`/api/password`，未改；新增契约见 §12。
