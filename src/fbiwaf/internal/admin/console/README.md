# FBI-WAF 融合安全控制台

独立的浅色管理控制台。生产资源只有 HTML、CSS 和原生 JavaScript ES Modules，无构建步骤、外部字体、CDN、第三方运行时依赖或演示数据。

## Go 接线

同包 `console_assets.go` 提供：

```go
var embeddedConsole embed.FS
func serveConsoleAsset(w http.ResponseWriter, r *http.Request) bool
func serveConsoleIndex(w http.ResponseWriter, r *http.Request)
```

根路径 `/`、`/index.html` 和 `/console-assets/*` 作为公开页面外壳提供。API 仍由管理面身份验证保护。先调用 `serveConsoleAsset`，根路径调用 `serveConsoleIndex`。资源允许列表只有 `console.css`、`api.js`、`ui.js`、`pages.js`、`app.js`；不会暴露此文档或 `qa/`。

页面发送同源 `fetch`，显式 HTTP Basic `Authorization`、`credentials: 'omit'`、`cache: 'no-store'`、`redirect: 'error'`、`X-Requested-With: XMLHttpRequest`。初始页面不请求任何 API；凭据提交后才验证身份。后端对于 XHR 的 401 应省略 `WWW-Authenticate`，避免浏览器原生 Basic 弹窗。凭据只存于模块内存，退出、刷新或页面隐藏卸载时清理，不使用浏览器存储。

`serveConsoleIndex` 设置 `script-src 'self'; style-src 'self'` CSP；不需要 `unsafe-inline`。

## 功能与接口

| 页面 | 真实端点 |
|---|---|
| 安全总览 | `GET /api/v1/stats/overview`、`GET /api/v1/alerts?limit=6` |
| 站点管理 | `GET/POST /api/v1/sites`、`GET/PUT/DELETE /api/v1/sites/{id}` |
| 融合策略 | `GET /api/v1/sites/{id}/policy`；运行模式与完整 `fusion` 使用单次 `PUT /api/v1/sites/{id}` 保存，然后重新读取策略 |
| 融合告警 | `GET /api/v1/alerts?trace_id=&site_id=&limit=200`、`PUT /api/v1/alerts/{id}` |
| 样本与反馈 | `GET /api/v1/samples?site_id=`、`POST /api/v1/samples`、`POST /api/v1/samples/export` |
| 访问控制 | `GET/PUT /api/acl`，整表写入并重新读取 |
| 规则中心 | `/api/rules`、`/api/rules/items`、`POST /api/rules/enable`、`disable`、`reload` |
| 订阅更新 | `/api/subscribe`、`check`、`apply`、`rollback`；动作请求体按当前实际实现发送 `{}` |
| 探针与节点 | `GET/PUT /api/v1/rasp/probes`、`GET /api/v1/nodes` |
| 系统与通知 | `GET /api/system`、`GET /api/defense`、`GET/PUT /api/v1/webhook` |
| 系统设置 / 全局响应页 | `GET/PUT /api/v1/response-pages`；只读写响应页对象 |

v1 响应使用 `{code,msg,data}`，旧 API 返回直接 JSON 或纯文本错误。任何 HTTP 或响应结构错误都显示失败，不生成替代数据。

策略包含七模块开关、`low/standard/high`、`observe_only`、D3 降级选项、三裁决阈值、自动封禁时长、IP/路径白名单和数值来源键 `module_weight_map`。默认值来自服务端；规范参考阈值为 0.75/0.40/0.90，权重语义/规则/BOT/CMS 为 0.40/0.25/0.20/0.15。融合分为原始加权和，不做归一化。旧站点 `fusion_enabled=false` 时明确提示尚未启用融合。

订阅源 GET 不回显已有公钥；保存时在必要情况下读取真实脱敏配置，仅提取匹配源的公开验签公钥，防止整表替换误清公钥。Webhook 签名密钥永不回显，未更换时不提交 `secret` 字段。

样本页可由导航或告警页进入；站点筛选仅影响样本列表，存储容量与导出范围均为全部站点。漏报表采集站点、trace、HTTP 方法、URI、攻击类型与来源，不采集认证头或请求体，也不允许修改标签和分区。提交仅含 `context/attack_type/origin`，后端固定为 `malicious/test`，导出映射为 `regression`。需要请求体的样本可使用文档描述的 API。

导出必须填写版本、来源、许可并显式选择 `synthetic`，经确认后将 `data.dataset` 保存为 UTF-8 JSON；不会下载整个响应包装。下载链接仅存在于当前对话框，关闭或重新生成时撤销 Blob URL。标签冲突、跨分区重复、容量满、未知站点、归档异常等错误保留服务端信息；失败时保留表单。导出不清空样本、不执行训练，也不替代独立评估集与生产发布门禁。

误报确认说明 `benign/train` 与精确请求临时放行（默认 7 天）的影响；成功结果和样本页均展示 `data.feedback` 的归档方式、健康、样本/容量、断电持久性、目录同步失败、未训练状态。目录同步失败仍可能是已提交结果，不能当作写入前失败或再次强制重试。Windows 不承诺目录重命名的断电持久性，以服务端字段为准。

## 状态与边界

- 所有数据由服务端返回；加载、错误、空态、403 权限态均明确呈现。
- 删除、配置写入、启停、更新、回滚、误报和探针模式变更都有确认对话框。
- 所有 API 字段使用 `textContent` 或表单 `.value` 渲染；响应页示例只序列化固定安全 DOM 到空权限 sandbox iframe，不执行用户模板、内联事件或动态代码。
- 原生 `dialog` 管理焦点，关闭恢复原焦点；导航支持键盘与 Escape；支持 reduced-motion 和 375px 布局。
- 告警与探针注册表目前是服务端有界内存；页面说明重启后可能清空。持久化配置会重新 GET 读取。
- 探针真实空态不推断在线数量；离线探针不能切换阻断；节点明确呈现是否支持集群发现。
- 当前本地启发式语义、SecRule/CRS 子集、IP/UA/频率防护按实际能力描述。没有用趋势图或模型标签冒充未提供的数据。
- `mirror` 是接收复制 HTTP 请求并分析后返回 204，不回源的审计入口。

## 验证

```powershell
python src/fbiwaf/internal/admin/console/qa/validate.py
node src/fbiwaf/internal/admin/console/qa/feedback-contract.mjs
```

验证脚本使用隔离临时 Chrome profile 和 CDP Fetch fulfill，**不启动 HTTP 服务器、不部署、不连接外部业务 API**。测试 fixture 仅在 Python QA 脚本中，未进入生产资源或 Go embed。测试精确覆盖真实请求路径、方法和响应契约；它证明前端行为，不代替真实部署后的业务联调。

`feedback-contract.mjs` 使用 Node 内建断言和 mock fetch，无第三方依赖，验证列表读取、漏报载荷、synthetic true/false 布尔值、dataset 解包、409/503 原始错误信息、异常 v1 包装、认证请求选项及退出后清除凭据；本次通过。它同样不替代真实 Go API 测试。

最近结果（2026-12-17）：51 项检查、33 个视口（1440/768/375）通过，包括原有站点 CRUD 与重读、策略原子保存、ACL、规则启停、订阅公钥保留、回滚、探针下发、Webhook 密钥保留，以及新增样本站点筛选、误报持久性提示和保存后禁用、漏报提交精确字段、行内错误与可聚焦摘要、409 保留表单、synthetic 必选、导出冲突无假下载、实际下载并解析 dataset JSON、regression 分区、满容量/归档异常禁用、503 页面错误。无浏览器运行时异常。结果保存为 `qa/report.json`，新增截图为 `qa/samples-desktop-fixture.png`；不得用作真实业务流量证据。

本次另通过四个生产 JS 文件的 `node --check`。控制台目录当前整体未跟踪，`git diff --check` 不覆盖这些新文件，不能当作完整差异证明；已人工审阅修改段。本次未运行 Go 测试、真实部署 API/重启联调或生产模型训练。截图已生成，但当前会话无可用视觉提供器，未完成人工视觉复核；响应式宽度通过浏览器 DOM 几何检查确认。

## 响应页品牌（2026-12-18）

站点编辑面板提供「继承全局设置」「使用内置默认」「自定义此站点」。分别写入 `response_pages: null`、`{}` 和完整自定义对象。非空对象整体覆盖全局；其空字段回到产品内置值，不逐字段继承。新建站点默认继承，编辑其它站点字段保留响应页配置。全局入口位于「系统设置」，通过专用 `GET/PUT /api/v1/response-pages` 保存并重新读取；请求体只包含响应页对象，不获取或回写完整配置，避免多站点 HTML 令整份配置超过管理请求 1 MiB 限制，也不触及其它配置或凭据。

常用品牌、帮助链接、页脚与三类文案直接编辑；高级 HTML 默认折叠。前端按 Unicode 字符统计文案，按 UTF-8 字节统计 URL（2048）与各模板（65536）；最终以服务端模板和配置校验为准。自定义人机验证模板必须恰好包含一次 `{{challenge}}`；正式组件由运行时注入。

「查看文案示例」只显示固定示例布局，不渲染自定义 HTML、不模拟真实挑战。输入经 `textContent` 构造独立文档后序列化，iframe 使用 `sandbox=""`、`referrerpolicy="no-referrer"` 及 `default-src 'none'; base-uri 'none'; form-action 'none'`，不允许脚本、同源权限或外部资源。继承模式按需读取全局文案；未保存的草稿仅用于本次示例。

真实 Chrome + 本地临时 Go handler 检查（无 API mock）：

```powershell
$env:PYTHONPATH = 'D:\工作区\FBI-WAF\work\toolchain\python-packages'
python src/fbiwaf/internal/admin/console/qa/response_pages_e2e.py
```

结果见 `qa/response-pages-real-report.json`：31 项通过（Chrome 158.0.8127.109，8.53 秒）。覆盖三态真实保存、读回与恢复默认，新建站点自定义保存，未相关编辑保留自定义对象，颜色及系统组件占位校验，隔离 iframe 实际显示转义文案、安全示例 DOM。额外创建六个站点各含三个约 65 KiB 模板，确认总配置超过 1 MiB 后，全局专用端点仍可保存和恢复默认，六站点模板、其它配置与原凭据落盘保持不变；响应页浏览器流程没有请求完整配置 API。另检查 390px reduced-motion 无横向溢出和浏览器无 JS 异常。现有真实 Go 控制台回归另通过 73 项，结果见 `qa/response-pages-regression-report.json`。桌面/手机截图以 `qa/response-pages-*.png` 命名；当前会话无视觉提供器，未作人工视觉复核。测试夹具使用明确的合成密钥并自动清理临时进程与状态，不部署生产环境。
