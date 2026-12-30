# 本地静态分析

在仓库根目录运行：

```sh
bash tools/static-analysis.sh
```

入口只在当前机器执行，已移除上传、SSH、密码认证、远端执行、自动信任主机密钥和自动安装工具的路径。曾暴露的凭据应由所有者轮换；删除脚本中的默认值不会撤销旧凭据或清除历史记录。

预先准备 Bash 4+、常用 GNU 命令、本地兼容 Go 工具链、staticcheck、race detector 所需 C 编译器与缓存的模块依赖。入口设置 `GOENV=off`、`GOTOOLCHAIN=local`、`GOPROXY=off`、`GOSUMDB=off`、`GOWORK=off`、`GOFLAGS=-mod=readonly`，防止隐式下载工具链/模块和改写模块文件。race 会执行项目测试代码；上述环境变量不构成限制测试代码访问网络或文件系统的沙箱。

每次运行创建独立的 `docs/evidence/static-analysis/runs/run-*` 目录，保留历史证据。可用 `--output-dir NEW_DIRECTORY` 指定其他新目录；相对路径从仓库根解析，父目录须已存在，已有目录会被拒绝。输出目录须位于 Go 模块外。

报告记录动态文件数量、运行前后 SHA-256 清单、各门禁和整体结果。独立原始文件保留命令参数、stdout/stderr 与实际退出码。文件计数覆盖 `src/fbiwaf` 下全部普通文件，只记录事实，不再要求固定数量。

退出码：

- `0`：build、vet、staticcheck、race、源码未变更五个门禁全部通过。
- `1`：已执行检查失败、产生意外诊断或源码发生变更。staticcheck 发现一律失败，登记过的发现也无豁免。
- `2`：执行不完整，包括缺少工具、证据路径不可用或执行意外中断；其他已失败门禁仍保留在报告中。

build、vet、staticcheck 要求退出码为零且输出为空；race 要求退出码为零且无 `DATA RACE` 诊断。历史报告仅说明原运行状态，不能证明当前源码通过。

离线回归使用临时目录中的合成工具，不执行真实 Go 分析：

```sh
python -m unittest discover -s tools -p test_static_analysis.py -v
bash -n tools/static-analysis.sh
```

验证链：

| Evidence | Finding | Path |
|---|---|---|
| 新入口不含远端传输/执行代码；离线测试拒绝 `--remote`，监测意外远端 helper | 默认纯本地，环境中的旧远端参数不触发连接 | `tools/static-analysis.sh`、`tools/test_static_analysis.py` |
| 合成 staticcheck 非零、登记发现、零退出伴随诊断均得到失败 | 检查异常不能被登记表转换为 PASS | `tools/test_static_analysis.py` |
| 缺少 Go/staticcheck、清单异常的负控得到 INCOMPLETE 与退出码 2 | 缺工具/执行不完整不能声称全部通过 | `tools/test_static_analysis.py` |
| 动态计数、源码变更、旧证据保护与默认新目录回归 | 数量随实际文件变化，源码变更失败，历史报告保留 | `tools/test_static_analysis.py` |

以上证据验证入口编排和结果判定，不证明应用静态分析发现已全部清零。实际扫描须在具备前述工具与依赖的机器另行运行。
