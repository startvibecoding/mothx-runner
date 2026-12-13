# mothx-tasker

token 保护的远程任务执行器，用来从 Linux/macOS 开发机驱动一台 Windows（或任意）主机，完成 mothx-runner 的 Windows 版本沙盒验证。

它不是 runner 的一部分。设计文档 §2 明确把“远程执行”列为非目标（接口预留）；本工具放在 `hack/` 下，只做开发/验证辅助，不改变 `ConfinedArgv` 接缝、不引入第三条执行路径，也不改变 runner 的失败契约。

## 它解决什么

Windows 后端（P2）已实现初始版本（`windows-token`），现在需要在 Windows 上验证的东西是：

- `mothx-runner.exe` 能构建、能启动；
- `doctor` 的平台链与 shell 候选探测；
- `selftest` 的逃逸用例集（write-restricted token + DACL + Job Object）；
- 原生 `go test ./...`（Windows 下没有 `linux` build tag 的用例）。

每次手动传二进制、开 RDP、复制 JSON 太慢。tasker 把这几步收成四条命令：

```sh
mothx-tasker push  --file dist/mothx-runner-windows-amd64.exe --name mothx-runner.exe
mothx-tasker run   doctor   --json
mothx-tasker run   selftest --json
mothx-tasker run   suite    --json
```

## 构建

在 Linux/macOS 上交叉编译：

```sh
GOOS=windows GOARCH=amd64 go build -trimpath -o dist/mothx-runner-windows-amd64.exe ./cmd/mothx-runner
GOOS=windows GOARCH=amd64 go build -trimpath -o dist/mothx-tasker-windows-amd64.exe ./hack/tasker
```

或者用 Makefile：

```sh
make tasker          # 本机二进制 mothx-tasker
make dist-tasker     # dist/ 下的 linux/amd64、windows/amd64、darwin/arm64
```

## 在 Windows 上启动服务

把 `mothx-tasker-windows-amd64.exe` 复制到目标机器：

```powershell
.\mothx-tasker-windows-amd64.exe serve `
  --token "replace-with-a-long-random-secret" `
  --listen 127.0.0.1:8765
```

常用参数：

| 参数 | 作用 |
| --- | --- |
| `--token` | 必需；也可用 `$env:MOTHX_TASKER_TOKEN` |
| `--listen` | 默认 `127.0.0.1:8765`；只在需要时改成 `0.0.0.0:8765` |
| `--workdir` | 上传目录与任务 cwd；默认 `%LocalAppData%\mothx-tasker` |
| `--source` | `gotest` / `build` / `vet` / `suite` 使用的 Go 检出目录（必须含 `go.mod`） |
| `--runner` | 显式指定 `mothx-runner.exe`；默认找 `<workdir>\bin\mothx-runner.exe`，再退回 PATH |
| `--allow-exec` | 启用 `exec` 任务（任意 argv，不经 shell）。默认关闭 |
| `--tls-cert` / `--tls-key` | 直接启用 HTTPS |

推荐通过 SSH 隧道访问，不要把端口暴露到局域网：

```sh
ssh -L 8765:127.0.0.1:8765 user@windows-host
```

如果确实需要直连，至少配置防火墙规则并加 TLS：

```powershell
New-NetFirewallRule -DisplayName "mothx-tasker" -Direction Inbound `
  -LocalPort 8765 -Protocol TCP -Action Allow
```

## Windows 后端现状

`windows-token` 后端在 Windows 上使用确定性 `S-1-4` SID、write-restricted token、DACL 授权/deny 与 Job Object；它经 `mothx-runner shim` 启动（Windows 没有 exec）。tasker 在 `doctor` / `selftest` 里自动把 runner 自身作为 `--helper` 传入。

结果会自报 `enforcement: partial`，`enforcementGaps` 至少包含：

- `hardlink-alias`：NTFS 硬链接可把授权文件别名到工作区外；
- `read-unrestricted`：读不设限；
- `appcontainer-acl-read`：低完整性/受限令牌可能读不了被 AppContainer 改过 ACL 的树；
- `integrity-not-low`：默认保持 medium 完整性（降到 Low 会阻断对既有 medium 工作区文件的写入）；
- `deny-carveout-absent`：某个受保护路径不存在且不能安全预创建时。

`selftest` 的 `write-outside-root`、`strict-mode-readonly`、`governance-readonly`、`timeout-kills-tree` 等用例走的是真实令牌/ACL/Job 路径；此外 Windows 专项还覆盖 multi-root、deny-exec、Unicode/空格/大小写路径、父进程与 `start /b` 孙进程的 Job 收敛。`hardlink-alias` 会被实测确认并以 skip 自报（已知缺口，不是通过）；`network-usable` 在 Windows 上标记为 skip（没有可移植的 TCP 探针，网络本就不隔离）。

注意：PATH 完全继承 tasker/runner 的父环境。如果 serve 启动时 PATH 为空，沙盒内的裸 `cmd.exe`、`git`、`ping` 会找不到；用绝对路径或通过任务 env 显式补 PATH。

如果 Windows 上没有 Go 工具链，可以在 Linux 上交叉编译测试二进制：

```sh
GOOS=windows GOARCH=amd64 go test -c -o dist/tests/runner-test.exe ./runner
```

用 tasker `push` 传到 `<workdir>/bin`，再通过 `exec` 设置 PATH 后运行。本次实测 runner / shim / windows-token / exec / policy / shell / winsid / task / env / CLI 共 10 个包的 Windows 测试二进制全部 PASS。

平台事实（restricting list 的保活组、default DACL 管道修复、ACE 首次传播）仍需 Windows CI 复验，见设计文档 v2.20。

## 从开发机使用

```sh
export MOTHX_TASKER_SERVER=http://127.0.0.1:8765
export MOTHX_TASKER_TOKEN=replace-with-a-long-random-secret

./mothx-tasker health
./mothx-tasker tasks

# runner 已 push 到 <workdir>/bin/mothx-runner.exe 之后
./mothx-tasker run doctor   --json
./mothx-tasker run selftest --json
./mothx-tasker run suite    --json

# 原生 Go 测试：--source 指向一个含 go.mod 的检出
./mothx-tasker run gotest -- -race ./...
./mothx-tasker run build  -- ./...
./mothx-tasker run vet    -- ./...
```

`run` 的退出码：

| 退出码 | 含义 |
| --- | --- |
| `0` | 请求完成，任务退出码为 0 |
| `1` | 请求完成，但任务退出码非 0（例如 selftest 有失败） |
| `2` | 用法错误 |
| `125` | 传输、配置或 tasker 自身失败 |

远端任务的退出码始终在结果 JSON 的 `exitCode` 里，不复用为 tasker 的退出码 —— 与 `mothx-runner` 的约定一致。

## 协议

所有端点都要求 `Authorization: Bearer <token>`（也接受 `X-Mothx-Token`）。默认只监听 127.0.0.1。

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| `GET` | `/healthz` | `{"ok":true,"version":…,"goos":…,"goarch":…}` |
| `GET` | `/v1/tasks` | 任务列表与当前配置 |
| `POST` | `/v1/run` | body：`{"task":"selftest","args":[],"timeoutSeconds":600,"cwd":""}` |
| `PUT` | `/v1/file` | 原始文件体；文件名放 `X-Mothx-Filename` 或 `?name=` |

`RunResult` 字段：`task`、`argv`、`cwd`、`exitCode`、`stdout`、`stderr`、`durationMs`、`truncated`、`error`、`startedAt`；`suite` 额外带 `steps`。

服务端任务表是固定的：`ping`、`doctor`、`selftest`、`version`、`gotest`、`build`、`vet`、`suite`、`exec`。

## 安全边界

这不是通用安全边界，按 `AGENTS.md` 的“程序意义上的安全”推导：

- token 必需且常量时间比较；默认 loopback；非 loopback 且无 TLS 时打印警告。
- 任务固定 allowlist；`exec` 独立开关，argv 直接交给 `exec.Command`，**没有 shell 解析**，所以引号、重定向、管道都不会被解释。
- 上传只写 `<workdir>\bin`，拒绝路径分隔符、盘符/ADS 冒号、Windows 保留设备名、尾随点/空格；单请求与总量都有上限。
- 每个任务有 deadline 与输出上限；并发数有上限（默认 4），超限返回 429。
- 结果与服务日志不记录 token；日志只含任务名、退出码、耗时与远端地址。
- 不做网络隔离、不做读限制；拿到 token 的人本来就能触发这些任务。

## 已知限制

- 沙盒命令走 `windows-token` 后端时，进程树由 Job Object 收敛（shim 退出即 `KILL_ON_JOB_CLOSE`）；tasker 自己的 `exec` 任务仍只是 `exec.CommandContext`，只结束直接子进程。需要进程树收敛时用沙盒命令，而不是 tasker 的 `exec` 任务。
- 不做命令审批/风险判定（上层职责）；TLS 只接受现成证书，不做 ACME/证书轮换。
- 不参与 `selftest` 的逃逸用例集，也不属于 SDK/CLI 的公开执行路径。
- `suite` 里的 `gotest` 只在 `--source` 存在且含 `go.mod` 时运行；否则在摘要里标记 skipped。
