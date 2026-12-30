# 检查管理 API 契约

此检查是离线源码契约检查，不代表部署验收或完整 OpenAPI 标准校验。当前文档有 **36 个操作：30 个规范合同操作、6 个非合同扩展**（1 个旧探针策略兼容操作、3 个 samples 操作、2 个 tamper baseline 操作），均标记 `x-contract-counted: false`；2 个合同操作保留 `partial`（告警处理、节点列表）。参数白名单支持参数特征；`x-implementation-status` 不表示运行时验收通过。

## 运行

在仓库根目录执行，使用 Python 标准库，无需安装依赖：

```powershell
python tools/openapi-contract-check.py
python -m unittest discover -s tools -p test_openapi_contract_check.py -v
```

若环境已提供 `openapi_spec_validator`，脚本自动追加真正的 OpenAPI 3.0 校验。CI 可要求它存在：

```powershell
python tools/openapi-contract-check.py --require-validator
```

该选项在依赖缺失时失败，不会安装包或静默降级。2026-12-17 当前文档已在隔离 Python 3.12.14 venv 中经 `openapi-spec-validator==0.9.0` 完整验证，未修改默认 Python。最终复验使用 DSH runtime Python 加当前 PowerShell 临时 `PYTHONPATH`；此前直接调用隔离解释器而未加载 `site-packages` 的 `No module named ...` 属于早期失败。全部直接与传递依赖版本和 wheel SHA-256 见 [hash 锁文件](../tools/openapi-validator-requirements.lock)；安装 wheel 存于 `work/openapi-standard/wheels/`，不入库。

在 Windows 仓库根目录复现，先下载所有锁定的 wheel 并创建隔离环境。安装和检查过程只临时改变当前 PowerShell 进程的 `PYTHONPATH`，命令结束后恢复原值：

```powershell
$py = 'C:\Users\10300\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe' # Python 3.12.14 runtime
python -m pip download --only-binary=:all: --dest work/openapi-standard/wheels -r tools/openapi-validator-requirements.lock
& $py -m venv work/openapi-standard/venv
& $py -m pip --python work/openapi-standard/venv install --no-index --find-links work/openapi-standard/wheels --require-hashes -r tools/openapi-validator-requirements.lock
$oldPythonPath = $env:PYTHONPATH
try {
  $env:PYTHONPATH = (Resolve-Path 'work/openapi-standard/venv/Lib/site-packages').Path
  & $py tools/openapi-contract-check.py --require-validator
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  & $py -m unittest discover -s tools -p test_openapi_contract_check.py -v
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
finally {
  if ($null -eq $oldPythonPath) { Remove-Item Env:PYTHONPATH -ErrorAction SilentlyContinue }
  else { $env:PYTHONPATH = $oldPythonPath }
}
```

该hash锁对应本次 Windows CPython 3.12 wheel集合（含 Windows ABI 专属 wheel），Linux/macOS 应另行生成并评审目标平台wheel hash锁，不要复用此锁。安装前应在隔离联网步骤下载wheel，并校验与锁文件的SHA-256；安装步骤使用 `--no-index` 离线解析。已安装环境运行 checker 不访问网络。完整证据（工具版本、每个依赖和哈希、原始输出/退出码、环境限制）见 [标准验证记录](security-baseline/OPENAPI-STANDARD-2026-12-17.md)。

## 检查范围与证据

| Evidence | Finding | Path |
|---|---|---|
| Go JSON 字段与 Validate 条件 | 修复 single_threshold/auto_ban_ttl_seconds/weights 等错名，补全部开关；block 0.50–1.20、observe 0.20–0.75、single 0.80–0.99、TTL 0–86400，权重 0–100 | [policy.go](../src/fbiwaf/internal/fusion/policy.go) → [OpenAPI](../src/fbiwaf/api/openapi.json) |
| v1Auth 与 probe report 分支 | 管理 Basic/Bearer 是可选认证方式且均受管理 CIDR 约束；mTLS 只在扩展中描述，避免 OpenAPI 3.0 非法 Security Scheme | [v1.go](../src/fbiwaf/internal/admin/v1.go) → `security` / `x-probe-transport-security` |
| v1SiteInput、site()、config validation | 去除重复 run_mode，补 SSL/CC 结构、站点域名数量及字段长度 | [v1.go](../src/fbiwaf/internal/admin/v1.go)、[validate.go](../src/fbiwaf/internal/config/validate.go) |
| Webhook handler 与 ValidateWebhook | 修复 timeout_seconds/retry_limit 为 timeout_sec/max_retries，补队列和事件过滤约束 | [webhook.go](../src/fbiwaf/internal/admin/webhook.go)、[配置校验](../src/fbiwaf/internal/config/webhook.go) |
| HTTPContext、samples handler、反馈存储 | context 使用真实字段；Go []byte 的 JSON 是 Base64；解码 body ≤65536 字节、URI ≤16384 字节、headers/params 各≤128项、身份/元数据长度有界 | [types.go](../src/fbiwaf/internal/fusion/types.go)、[v1_samples.go](../src/fbiwaf/internal/admin/v1_samples.go)、[feedback_store.go](../src/fbiwaf/internal/fusion/feedback_store.go) |
| Policy.ParameterWhitelist、ParameterWhitelistEntry.Validate、v1Whitelist | 补 parameter_whitelist（≤1000项）与 path/method/parameters；GET/HEAD、规范路径≤2048字节、完整query 1–32项；ip/path 的 value 与 parameter 的 entry 按字段存在性互斥，显式 null 也不得代替省略 | [policy.go](../src/fbiwaf/internal/fusion/policy.go)、[parameter_whitelist.go](../src/fbiwaf/internal/fusion/parameter_whitelist.go)、[v1.go](../src/fbiwaf/internal/admin/v1.go) → `Policy` / `ParameterWhitelistEntry` / `Whitelist` |

脚本检测重复 JSON 键、所有本地 `$ref`、operationId 唯一性、路径参数、响应描述、认证引用、3.0 安全类型和操作计数；并将 10 个 schema 的字段集合与 Go JSON tags 精确比较。数值范围、参数白名单容量/引用/必填项及 value/entry 的 oneOf/not 互斥为根据当前源码录入的回归断言，并非通用 Go 校验表达式解析器或 JSON Schema 验证器。17 个 unittest 包含有效契约及重复键、坏引用、重复 operationId、3.1 认证类型、错字段、错范围、参数容量/边界、互斥移除和 null 放宽的负向用例。

2026-12-17 执行结果：离线契约检查与完整 `openapi-spec-validator 0.9.0` 校验均 PASS（documented=36、contract=30、extensions=6、partial=2、go_field_schemas=10）；17 个 unittest 全部通过。标准验证器按 OpenAPI 文档声明版本校验结构及schema；它不替代运行中服务的完整 HTTP 验收，也不访问远程 `$ref`。

## 解释限制

OpenAPI 的 `maxLength` 计算字符数，Go `len(string)` 计算 UTF-8 字节数；中文等多字节输入仍以服务端字节限制为准。`x-max-decoded-bytes` 明确记录 Base64 解码后的限制。跨字段阈值比较、模块权重键 1..8、域名语法、启用 Webhook 时的有效密钥和 URL 约束在描述中记录，最终由运行时校验。

参数白名单的 path 还须通过 Go 规范路径/URI 校验，禁止转义及歧义路径；参数键非空且≤256字节，值≤2048字节，均为有效 UTF-8 且无控制字符。OpenAPI 3.0 无 `propertyNames`，键限制和路径规范性在 schema 描述中记录，不声称静态关键字完整表达。匹配仅覆盖无 body 的完整解码 query，重复键、额外参数、body/truncated body 不匹配，不将表单或 Cookie 当作 query。

文档保留通用 `{code,msg,data}` 响应 envelope，尚未逐操作穷举 data schema。源码还支持 whitelist DELETE、webhook PATCH 与探针 POST 事件/heartbeat，这些未加入本管理合同的36操作清单。完整路由覆盖与运行时行为须另行验收；`x-implementation-status` 不能替代验收结论。
