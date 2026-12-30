# FBI-WAF 交付文档（v0.9 / 2026-12-14）

自研 WAF：Go + Caddy 风格配置 + ModSecurity 兼容规则语法 + 站点级策略运行时。
工程位于 `D:\工作区\FBI-WAF`，远程构建/验证机 `103.121.94.54:43562` 的 `/root/waf-lab/`。

---

## 1. 融合来源与取舍

| 来源 | 借鉴的机制 | 本工程落地 |
|---|---|---|
| **SafeLine 雷池** | 语义分析引擎、动态防护（HTML 混淆）、人机校验、链路加密、控制台 | `internal/semantic`（协议/SQL/XSS 语义判定）、`internal/dynamic`（脚本解码 shim + `debugger` 反调试）、`internal/cc`（挑战页 + HMAC 令牌）、`site.LinkCrypt`（`/.fbiwaf/go/<b64>` 跳转改写）、`:9450` 管理 API |
| **ModSecurity** | SecRule 语法、变量体系（`ARGS`/`FILES_NAMES`/`REQUEST_HEADERS`…）、`t:` 变换链、异常评分、CRS | `internal/rules`（SecRule 解析器 + 变量解析）、`internal/ruleset/rules/*.conf`（80条，其中70条启用语法树必要字面量门控） |
| **uuWAF 南墙** | 人机校验 + 站点级限速联动、CC 自动封禁 | `cc.Manager`（rps/burst 桶、`AutoBan`、`ChallengePass` 四态裁决） |
| **BT-WAF 堡塔** | 极简配置驱动（JSON 站点块）、上游反代直连 | `config.Config`（sites/upstream/ssl/cc/link_crypt/dynamic 全 JSON） |
| **httpwaf 2.0** | 轻量单二进制、低延迟、规则即文件 | 单静态二进制（7.0 MB）、`//go:embed rules/*.conf` |

刻意不做的：管理后台前端（只有 API）、集群同步 —— 保持单机可审计；规则订阅仅支持已配置并验签的来源，不等于多节点同步。

## 2. 目录结构

```
src/fbiwaf/
  cmd/fbiwaf/main.go          # 入口：HTTP :8080 / HTTPS :8443 / admin :9450
  internal/config/            # JSON 配置 + 热重载（SIGHUP）
  internal/rules/             # SecRule 引擎：parser/vars/transform/ops/engine
  internal/ruleset/rules/     # 10-protocol 20-attack 25-bypass 30-outbound
  internal/semantic/          # 语义判定：protocol.go sql.go xss.go semantic.go
  internal/site/              # 站点运行时：反代、链路加密、动态防护、挑战页
  internal/cc/                # 限速 + 封禁 + 令牌
  internal/dynamic/           # HTML 重写（script shim / 注入 form 字段）
  internal/audit/             # JSONL 审计 + 上送
tools/                        # 部署与验证脚本（见第 6 节）
```

## 3. 部署

```bash
cd /root/waf-lab
./build.sh                       # 解包 src.tgz → go build ./cmd/fbiwaf -o fbiwaf-bin
./fbiwaf-bin -config test/config.json
# 校验
curl -s http://127.0.0.1:8080/                    # 200
curl -s "http://127.0.0.1:8080/?id=1%20or%201=1"  # 403
```

配置骨架（`test/config.json`）：

```json
{
  "server": { "http_addr": "0.0.0.0:8080", "https_addr": "0.0.0.0:8443",
              "admin_addr": "0.0.0.0:9450", "proxy_ip_header": "X-Forwarded-For" },
  "admin": { "user": "admin", "secret": "<HMAC 密钥>", "password": "<bcrypt 或明文>" },
  "mode": "block",
  "cc": { "enabled": true, "rps": 50, "burst": 100, "window_sec": 10, "auto_ban_sec": 600 },
  "sites": [{
    "name": "demo", "domains": ["demo.local"], "upstream": "http://127.0.0.1:9000",
    "link_crypt": true, "dynamic": false, "tamper": false,
    "ssl": { "cert": "", "key": "", "backend_tls_insecure": true },
    "cc": { "enabled": false }
  }]
}
```

要点：
- `admin.secret` 同时用于 CC 令牌 HMAC 与挑战票据，站点级 CC 与全局 CC 共用该密钥，故令牌可跨管理器校验。
- 站点 `cc.enabled=true` 时**按站点建独立限速器**（未配置的字段回落全局 `cc`）。
- `ssl.cert/key` 均为空且 `https_addr` 非空时，启动即生成自签证书（RSA 2048，CN 取首个域名）。

## 4. 规则语法（SecRule 子集）

```
SecRule ARGS:q "@streq hit" "id:1000,phase:1,deny,status:403,severity:CRITICAL,msg:example,t:urlDecode,t:lowercase"
```

- 变量：`ARGS` `ARGS_POST` `ARGS_GET` `ARGS_NAMES` `REQUEST_HEADERS` `REQUEST_HEADERS_NAMES` `REQUEST_URI` `REQUEST_URI_RAW` `REQUEST_BODY` `REQUEST_METHOD` `REQUEST_COOKIES` `REQUEST_COOKIES_NAMES` `REMOTE_ADDR` `QUERY_STRING` `FILES` `FILES_NAMES` `RESPONSE_HEADERS` `RESPONSE_BODY`（`|` 并联、`&` 串联、`!` 取反、只读集合自动跳过）。
- **`FILES` = multipart 字段名；`FILES_NAMES` = 客户端原始文件名**（对齐 ModSecurity 语义，上传规则请用后者）。
- 多文件按完整文件名原字符串升序加载，文件内行序与链保持；不按配置数组、规则ID或自然数字排序。跨文件TX初始化和legacy首个allow/deny依赖需用文件名控制，嵌入名与外部完整路径共同排序；统计列表返回独立副本。详见[加载顺序与迁移](../../../docs/ops/RULE-LOAD-ORDER.md)。
- `@streq` 在运行时展开目标宏后按完整字节比较，`000041` 与 `41` 不相等；不修剪空白、不折叠大小写或 Unicode 规范化，详见[精确字符串比较](../../../docs/ops/STREQ-OPERATOR.md)。`@eq` 独立按 signed32 十进制前缀比较，`41tail` 与 `41` 相等，非法/越界值映射零，详见[eq迁移](../../../docs/ops/EQ-OPERATOR.md)。`lt/le/gt/ge` 按signed64前缀比较，非法值零、越界饱和，详见[有序比较迁移](../../../docs/ops/ORDERED-OPERATORS.md)。比较目标均展开宏，显式输入变换仍生效；原生atoll越界不作可移植兼容保证，完整上游兼容尚未验收。
- `@within` 在展开目标宏后检查目标是否包含输入的完整字节子串，区分大小写、不裁剪空白、空输入匹配；不再按空格分词。内置危险方法规则100001改为锚定正则以保持有效ASCII完整方法集合；RPC证据中的非法UTF-8只在输出边界转换为可显示文本，原字节检测不变。详见[within与RPC输出](../../../docs/ops/WITHIN-OPERATOR.md)。
- `@contains/@beginsWith/@endsWith` 对展开后的目标执行精确字节包含／前缀／后缀匹配，区分大小写、不裁剪空白，空目标对任何已存在值均匹配；缺失字段不会伪造空值。前后缀不再退化为任意位置包含，详见[字符串位置匹配迁移](../../../docs/ops/STRING-POSITION-OPERATORS.md)。
- `@containsWord` 对展开后的目标执行精确字节子串匹配，只有相邻ASCII字母阻止匹配；数字/下划线/高字节均为边界，继续检查后续重叠出现。空目标对已存在值匹配、缺失候选不匹配，详见[词边界迁移](../../../docs/ops/CONTAINS-WORD-OPERATOR.md)。
- `@strmatch` 对展开目标执行区分大小写的原始字节子串匹配，`*`/`?` 是字面内容，保留NUL/非法UTF-8；不再转为通配正则。原有通配自定义规则需迁移，详见[字面匹配迁移](../../../docs/ops/STRMATCH-OPERATOR.md)。
- `@noMatch` 对任意已存在候选恒false，参数不参与匹配；`!@noMatch` 由规则否定流程变为true，缺失候选仍不命中。详见[恒不匹配说明](../../../docs/ops/NO-MATCH-OPERATOR.md)。
- `@validateUrlEncoding` 保留原非法百分号编码判定，但不返回捕获值；显式capture按统一动作清理旧槽，不再将原输入写入TX:0影响后续规则。详见[URL验证捕获边界](../../../docs/ops/URL-VALIDATION-CAPTURES.md)。
- `@validateByteRange` 加载时校验逗号分隔的十进制字节/闭区间并编译只读表；空项、越界、倒序、符号和垃圾后缀均报错，错误条件所属链丢弃，后续独立规则继续加载。详见[字节范围配置迁移](../../../docs/ops/BYTE-RANGE-VALIDATION.md)。
- `@pm` 预编译只读字面短语自动机：任意位置子串、仅折叠ASCII大小写；`*`/`?`/`!`为字面字节，空词表不匹配，目标不展开宏。hex/转义先解析再按六个ASCII空白拆词，保留NUL与高字节，详见[短语匹配迁移](../../../docs/ops/PHRASE-MATCH-OPERATOR.md)。`pmFromFile`/`pmf`已接通规则目录内的有界本地文件加载，每行完整字面短语、加载后快照，数据修改需重载；不支持网络/绝对路径或数据上传，详见[文件短语配置](../../../docs/ops/PHRASE-FILE-OPERATORS.md)。`ipMatchFromFile`接通单个本地IP/CIDR文件、严格条目与地址族隔离，坏引用/坏条目隔离所属链，详见[IP文件配置](../../../docs/ops/IP-FILE-OPERATOR.md)；全部捕获/偏移及完整上游语法仍未验收。
- `@rx/@rxglobal` 的预筛选使用Go标准库正则语法树提取必要条件，支持局部标志／转义／可选类的正确语义，遇到Unicode SimpleFold跨ASCII字符时交给正式正则，避免Kelvin／长s漏检；最终捕获／否定契约保持。已有128KiB正则前缀限制未扩大，不保证全正文检测；详见[正则门控记录](../../../docs/ops/REGEX-PREFILTER.md)。
- 正则表达式在加载时编译并复用；无效`rx/rxglobal`及裸正则报文件/行号并隔离所属链，管理API在写盘前拒绝。前瞻、反向引用等RE2不支持的PCRE语法会显式报错，详见[正则加载校验](../../../docs/ops/REGEX-LOAD-VALIDATION.md)。Engine.Load仍为部分加载，不承诺整包回滚。
- 显式操作符名称只接受已有可执行分支，拼写错误/空名称和未接通的beginsWithWord、geoLookup、verifyCC加载时报错，避免被当作子串执行；裸正则、SecAction及有效名称大小写保持支持。详见[操作符名称校验与迁移](../../../docs/ops/OPERATOR-NAME-VALIDATION.md)，名称有效不代表文件加载等完整上游语义已验收。
- `t:` 变换只接受现有非空名称，拼写错误、空名称和动态名称加载时报文件/行号并隔离所属链；管理API写前拒绝，`SecAction`及`none`前后声明均校验。现有别名和历史原值分支保持，名称通过不是完整上游语义验收。详见[变换名称校验与迁移](../../../docs/ops/TRANSFORM-NAME-VALIDATION.md)。`t:none` 清除本条规则此前变换，只有最后一个 none 之后的后缀依序执行；子条件各自计算，HTTP解析和回源原文不受影响，详见[清链语义与迁移](../../../docs/ops/NONE-TRANSFORM.md)。
- 变换：`urlDecode` `urlDecodeUni` `htmlDecode` `htmlEntityDecode` `cssDecode` `jsDecode` `lowercase` `trim` `compressWhitespace` `removeComments` `removeCommentsChar` `normalizePath` `normalizePathWin` `base64Decode` `hexDecode` `sqlHexDecode` `cmdLine` `length` 等（链式 `t:` 可叠加）。`htmlEntityDecode` 是单遍 SecLang 字节解码，旧 `htmlDecode` 保留 HTML5 Unicode 行为，二者不是别名；详见[实体变换迁移](../../../docs/ops/HTML-ENTITY-TRANSFORMS.md)。`cssDecode` 最多消费六位 hex、只跳过一个 ASCII 空白，不递归输出；详见[CSS 变换](../../../docs/ops/CSS-TRANSFORMS.md)。`hexDecode` 对每个原始字节对执行无符号运算，包含非 hex 字节，丢弃奇数尾；旧拼写 `sqllhexdecode` 保留历史行为，详见[通用 hex 解码](../../../docs/ops/HEX-DECODE-COMPATIBILITY.md)。
- `t:lowercase/t:uppercase` 仅转换ASCII字母，其他字节（含Unicode原编码、NUL及非法UTF-8）保持，检测变换不改写回源。原先依赖Unicode大小写映射的外部规则需要迁移；详见[大小写变换边界](../../../docs/ops/CASE-TRANSFORMS.md)。
- `t:trim/trimLeft/trimRight` 统一以ASCII空格及HT/LF/VT/FF/CR为首尾空白，分别删除双侧/左侧/右侧；保留内部内容、Unicode空白、NUL及非法UTF-8。详见[首尾空白迁移](../../../docs/ops/TRIM-TRANSFORMS.md)。
- `t:compressWhitespace` 将连续ASCII空白压为一个空格，保留首尾单空格；`t:removeWhitespace` 删除六种ASCII空白及每个C2/A0字节（可以留下非法UTF-8片段），均不使用Unicode空白分类。回源原文保持，详见[空白压缩与移除迁移](../../../docs/ops/WHITESPACE-TRANSFORMS.md)。
- `t:parityEven7bit/parityOdd7bit` 按固定上游行为统计原始八位的奇偶性，再设置或清除最高位；低七位和长度保持，重复执行不一定幂等，Unicode输入也按原始字节处理。详见[奇偶变换迁移](../../../docs/ops/PARITY-TRANSFORMS.md)。
- 规则文件接受完整名称的 `SecRule`、`SecAction` 及保守子集 `SecDefaultAction`，支持ASCII大小写和续行；其他指令显式报文件/逻辑起始行并隔离整个文件，管理API写盘前拒绝。文件开头允许一个UTF-8 BOM。`SecRuleEngine`、`SecMarker` 等仍未接通；`SecDefaultAction` 仅支持文件内每个phase 1–4一条、显式phase、disruptive/pass、状态、日志标记和变换，规则省略phase默认2，显式动作覆盖同组默认，链子条件只继承变换，t:none/redirect/控制和元数据默认动作拒绝。不能据此声称完整ModSecurity兼容；详见[文件指令边界](../../../docs/ops/RULE-DIRECTIVE-BOUNDARY.md)。其他有效文件可继续加载，整包last-good回滚不在本轮范围。
- 最终动作参数之后的多余token、行尾注释和同一逻辑行第二条指令均明确报错，紧邻闭引号/闭方括号的文字也拒绝；注释请独占一行。完整动作中可识别的错误chain会连同后续链尾隔离，相邻有效规则继续加载。物理行尾空白仍按原规则规范化，管理v1续行限制保持；详见[规则参数边界与迁移](../../../docs/ops/RULE-ARGUMENT-BOUNDARY.md)。
- 动作名称只接受已登记的27个名称，拼写错误/动态/未知名称及未实现multiMatch/initcol/skip/skipAfter/expirevar明确报源行并隔离所属链，管理API写前拒绝。完整参数中的同名文字保持，大小写与既有t:诊断保持；名称接受不代表完整参数语义或CRS兼容。详见[动作名称校验与迁移](../../../docs/ops/ACTION-NAME-VALIDATION.md)。
- `phase`的每个声明必须能解析为整数1至4，坏值/空值/宏/越界报文件和行号并隔离所属链，管理API写前拒绝；省略默认2，合法重复仍取第一个，子条件继承链首阶段。原可解析的`+01`和前导零保持，阶段5与名称别名未支持；融合出站阶段3/4仍未接通。详见[阶段参数与迁移](../../../docs/ops/PHASE-VALIDATION.md)。
- 显式`status`及非空`deny/block/drop`内联状态参数只接受可完整解析的整数400至599，检查所有重复声明及链子段，错误隔离所属链、管理API写前拒绝。裸动作默认值和合法动作覆盖顺序保持；这与上游任意状态解析不同，`status:200/302/999`需迁移，详见[状态参数与迁移](../../../docs/ops/STATUS-VALIDATION.md)。
- legacy `POST /api/reload`、`PUT /api/rules/file`先完整读取并编译候选；配置源缺失、非普通文件、超限或编译失败返回503并保留旧规则，编辑也保留原文件。有效空文件仍可清除自定义规则，内置规则保留。启动/-check也拒绝坏源，SIGHUP先编译再提交，订阅回调失败向上传递并保留旧规则；订阅磁盘已提交版本不会自动撤销。配置中自定义路径必须存在，仅用内置规则请明确设置rules.files为空。详见[规则加载失败保持与迁移](../../../docs/ops/RULE-RELOAD-ATOMICITY.md)。
- 引用参数只由同种引号关闭，异类内引号不再导致逗号或变量竖线误拆；setvar只移除一层同种成对包装并保留正文尾引号，后续TX精确匹配按完整文本执行。示例、证据和仍未验收的语法范围见[混合引号说明](../../../docs/ops/RULE-QUOTE-KIND.md)。
- `ctl`加载仅接受ruleEngine/requestBodyAccess/responseBodyAccess三个键和On/Off/0/1，带引号列表逐项校验，未知键、坏值及空项报源行并隔离所属链，管理API写前拒绝。ruleEngine在完整匹配root/chain动作结束后取最终值：Off停止本事务后续规则/阶段及rules语义入口，同一规则动作中On可恢复，后续规则不可自行唤醒；保留既有动作和finding，独立协议/CC/融合模块保持。requestBodyAccess的Off隐藏规则正文/派生参数/上传变量及rules请求语义中的正文参数，On可在后续规则恢复，缓存按可见性和Count隔离；读取解析及回源原文保持。responseBodyAccess的Off隐藏规则响应正文/长度并停止rules响应语义，On恢复；RESPONSE_*按当前响应实时解析避免入站预热空值，状态码/响应头可见。legacy执行阶段3/4，融合出站仍用独立扫描/脱敏路径；正文读取/采集阶段控制仍开放。详见[ctl参数与执行边界](../../../docs/ops/CTL-VALIDATION.md)。
- 响应头 `X-FBI-WAF` 取值与模式严格对应，共四种：`block`（已拦截）、`monitor;score=N`（monitor 模式下命中未拦，N 为该方向异常分）、`pass;score=N`（block 模式下命中但未达门限）、`pass`（无命中）。篡改页（link-crypt/tamper 命中）另记 `tampered`。
- 内置两处硬编码协议判定不走规则文件：协议层（畸形 header/方法/绝对 URI 等，score≥8 即 deny）与请求体走私（`req.TransferEncoding` + 体内嵌 `GET/POST ... HTTP/1.x`，score 10）。

新规则文件放进 `internal/ruleset/rules/` 即被 `//go:embed` 收编（当前4文件／80条／70条启用字面量门控）。

## 5. 与五家产品能力对照（实测口径）

| 能力 | 雷池 | ModSecurity/CRS | 南墙 | 堡塔 | httpwaf2.0 | **FBI-WAF** |
|---|---|---|---|---|---|---|
| 规则语法 | 自有+语义 | SecRule（事实标准） | 自有 | 自有 | 自有 | SecRule 兼容子集 ✅ |
| 语义引擎 | ✅ 强 | ❌（靠 PCRE） | 部分 | ❌ | ❌ | ✅ SQL/XSS/协议 + 十六进制/注释绕过识别 |
| 动态防护 | ✅ | ❌ | ✅ 部分 | ❌ | ❌ | ✅ script shim + 反调试注入 |
| 链路加密 | ✅ | ❌ | ❌ | ❌ | ❌ | ✅ `/.fbiwaf/go/` 改写+302 |
| 人机校验/CC | ✅ | ❌ | ✅ | ✅ 基础 | ❌ | ✅ 四态（Allow/Limit/Ban/ChallengePass） |
| 站点级独立限速 | ✅ | ❌ | ✅ | ✅ | ❌ | ✅ 每站点独立 Manager |
| 配置形态 | Web UI+DB | Apache/Nginx 指令 | Web UI | Web UI | 文件 | JSON 单文件 |
| 单二进制 | ✅ | ❌ | ✅ | ❌ | ✅ | ✅ 7.0 MB |
| 部署复杂度 | 中（Docker） | 高 | 中 | 低 | 低 | 低（二进制 + JSON） |

## 6. 验证结果

构建：`go1.23.4 linux/amd64`，`GOPROXY=off` 离线编译通过，`go vet` 干净。

- **攻击/正常矩阵 `matrix.sh`：通过 60 / 失败 0**（SQLi/NoSQL/XSS/SSTI/命令注入/文件上传/穿越/SSRF/RCE 探针/扫描器 UA/协议畸形/日志4j + 12 条业务白名单）。
- **绕过集 `bypass.sh`：通过 48 / 失败 0**（大小写、双重 URL 编码、Unicode 编码、注释分割、反引号恒真、十六进制字面量、XSS 堆叠编码、双重编码穿越、分块走私、伪造 UA、`X-Forwarded-For` 伪造 8 个回环 IP、multipart 文件名伪装、SVG 脚本、8 条业务正常流量 200 无 FP）。
- **原始 socket 走私**：`smuggle.py`（裸 socket 发 TE.CL）→ **400**。注意 curl 会自己改写 chunked framing，测不出来。
- **高级功能（第二实例 8090/8443/9450）**：
  - 链路加密 ✅ 响应 `X-FBI-WAF-LinkCrypt: 1`，外链改写为 `/.fbiwaf/go/aHR0…`，访问 302 到原 URL；
  - 动态防护 ✅ `X-FBI-WAF-Dynamic: 1`，body 尾部出现 `atob`/XOR/`eval` 解码 shim 与 `debugger` 反调试；
  - HTTPS+SNI ✅ TLSv1.3 200，自签证书（verify=18 符合预期）；
  - 站点级 CC ✅ 同 IP 连打：`200 429 429 429 429`（修复前全 200，根因是全局 `cc.New` 只读 `cfg.CC` 默认值）；
  - 控制台 ✅ 无凭据 401，`/api/overview` 返回 `rules:80 / gated:69 / mode:block`。
- **性能**：4 vCPU、backend 为 Go 回环 echo，`bench -c 8 -n 8000`：WAF 直通 ≈ 后端直连的 92%，P99 增量 < 3 ms（同机对比；关 CC 后测）。

已知缺口（诚实记录）：
1. ~~防篡改实现未写~~ → 已实现并现场验收：命中 `modified` 返回 503、基线吻合返回 200、基线跨重启持久（证据见 §8）。
2. `dynamic`（动态混淆）只做脚本 shim，未做 DOM 级水印；`link_crypt` 只在 `/go/` 路由生效，未做全站改写。
3. SQLi 语义覆盖已知变体（注释/双写/十六进制/引号恒真/双解码），未做完整语法树解析；盲注时序类只靠规则。
4. 人机校验页已下发令牌，但"令牌→放行"的端到端断言未在脚本里跑通（`429` 挑战页正常，cookie 回填断言待补）。
5. 无集群/图形化后台；规则订阅为单机已配置来源的受控落盘与回调，不提供集群同步。基准压测受 Python 回源限制，只证明"WAF 自身开销可忽略"，不代表极限吞吐。

## 7. 运维脚本（`tools/`）

| 脚本 | 用途 |
|---|---|
| `put.py <local> <remote>` | SFTP 上传 |
| `sh_exec.py "<cmd>"` | 远端执行并回传 stdout |
| `build.sh` | 远端解包+编译 |
| `matrix.sh` / `bypass.sh` | 回归矩阵 / 48 条绕过 |
| `smuggle.py` | 裸 socket 走私探针 |
| `bench` 子命令 | `fbiwaf-bin -bench` 风格压测（见 `cmd/fbiwaf`） |
| `feat_setup.sh` / `feat_restart.sh` / `feature.sh` | 高级功能实例搭建/重启/五项断言 |
| `feat_restart.sh` | 重定向式重启（避免 `setsid &` 挂住 SSH 通道 —— 踩过的坑） |

## 8. 终版闭环补记（2026-12-14 21:57）

本轮把"账单上的每一行"都落到可复现的证据上，环境：`103.121.94.54:43562`，`/root/waf-lab`。

### 8.1 代码闭环

| 项 | 状态 | 证据 |
|---|---|---|
| `server.trusted_proxies` 真正生效 | 已接线 | `site.go`：`Runtime.trustd []netip.Prefix`、`parseTrusted()`、`trustedPrefixes()`；`tx.Populate(..., trusted, limit)`；XFF 仅当 `tx.PeerTrusted(...)` 为真才转发；inline 挑战页同样走可信判定 |
| 防篡改可观测 | 已加 | `FBIWAF_TAMPER_TRACE=1` 时打印 `[tamper] path=… status=… verdict=… base=…`，启动时打印 `[tamper] 站点 … 已启用 基线=… 条目=N` |
| 基线条目统计 | 已加 | `func (t *Tamper) Len() int` |
| gofmt | 已整洁 | 远端 `gofmt -l .` 由 17 文件 → 0 文件；`go build ./...` OK |
| 单测 | 全绿 | `go test ./...` → 9 个包 ok（含 `internal/site` 的 `TestTamperVerdicts` / `TestTamperPersists`） |

### 8.2 防篡改三项现场验收（`tam.local` → 127.0.0.1:9002）

```text
# ① 基线写 deadbeef（与真实内容不符）→ 判定篡改
[tamper] path=/index.html status=200 verdict=modified base=1
curl -w '%{http_code}' → 503        # 页面被拦截，X-FBI-WAF: tampered

# ② 基线改为上游真实 body 的 sha256（e2863688…1802）
[tamper] path=/index.html status=200 verdict=ok base=1
curl -w '%{http_code}' → 200        # 正常放行

# ③ 重启进程，基线文件 data/tamper-tam.local.json 自动载入
[tamper] 站点 tam.local 已启用 基线=data/tamper-tam.local.json 条目=1
curl -w '%{http_code}' → 200        # 跨重启持久，未丢基线
```

判定口径：基线是 `路径 → sha256(body)`，只对 `200` 且 `Content-Type` 为 html/js/css、未截断（>4MiB 跳过）、未压缩的响应做校验。

### 8.3 终版二进制回归（`fbiwaf-bin` 由 `gofmt` 后的源码重建）

```text
matrix.sh  → ok 60 / fail 0        # 60 条攻击与放行矩阵全绿
bypass2.sh → ok 48 / fail 0        # 48 条 WAF 绕过手法全绿
```

### 8.4 交付物

| 文件 | 说明 |
|---|---|
| `dist/fbiwaf-src-20261214.tgz` | 完整源码（gofmt 后） |
| `dist/FBI-WAF-交付文档.md` | 本文档 |
| `dist/fbiwaf-bin` | Linux/amd64 静态二进制（CGO 关闭） |
