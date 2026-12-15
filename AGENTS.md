# AGENTS.md

Guidance for AI coding agents working in this repository. Read this before exploring or editing code.

## 项目快照

- **mothx-runner**：跨平台命令沙盒 + 执行器，覆盖 macOS / Linux / FreeBSD / OpenBSD / NetBSD / DragonFly BSD / Windows。
- **目的只有两件事**：① 让 agent 更顺地执行（shell 语义与用户习惯不变、失败可归因、被拒后有明确出路、提示预算极小）；② 控制 agent 的影响范围（把"能写哪里、能跑多久、进程树多大"变成可声明、可强制、可观测的策略）。
- **定位**：文件系统写作用域 + 进程树收敛 + 诚实标注的边界，**不是通用安全边界**。
- **形态**：SDK（Go 库 `runner/`，进程内接入）+ CLI（`cmd/mothx-runner`，JSON 接入）双外壳，共享同一套语义。
- **状态**：**P0、P1 已实现并通过测试**，P2 的 Windows `windows-token` 后端（确定性 SID + write-restricted token + DACL + Job Object，经 shim 启动）已实现，P3 的 Linux landlock 回退、OpenBSD `unveil+pledge`、FreeBSD root-only `jail` 后端、P4 的审计日志、资源限制、macOS 违规归因，以及 opt-in 的 `deny-default` profile、凭据掩码、`session`/`process` 作用域与虚拟命令翻译也已实现（PolicyIR、平台链与协商、`ConfinedArgv` 接缝、执行器、任务级延续性、提权编排、审计、shim + rlimit、公开 SDK、CLI、doctor、selftest）；后端目前是 Linux bwrap/landlock、macOS Seatbelt、OpenBSD `unveil+pledge`、FreeBSD `jail`（root-only 写作用域）、Windows `windows-token` 与 none。Windows 的令牌/ACL/default DACL/低完整性等平台事实仍需 Windows CI 复验（见设计文档 v2.20）。
- **语言**：Go（与 mothx 主仓同栈）。最终选型确认见设计文档 §13 第 1 条（是否引入 cgo、helper 分发与签名）。
- **与 mothx 的关系**：mothx（`github.com/oschina/mothx`）通过 SDK 进程内接入；其他语言 / 其他 agent 通过 CLI + JSON 接入。

## 动手前必读

- **设计文档（唯一设计真源）**：`docs/notes/20261213-sandbox-executor-design.md`
- **调研报告（只作证据与先例，不要照抄）**：`docs/notes/sandbox-shell-调研报告.md`（Codex / Claude sandbox-runtime / Gemini CLI / DeepSeek Harness 等源码级调研）。设计文档 §3.1 列出了我们与各家的关键差异 —— 引用业界方案时写清"为什么我们不同"，不要把别人的字段名、清单、退出码直接搬过来。
- **引用约定**：文档里的 `报告 §x.y` 指调研报告；未加前缀的 `§N` 指设计文档。

## 不可违背的原则（改动前先对照）

1. **策略即数据**：策略以结构化数据传给 helper / 后端，**绝不**拼成命令行片段或 shell 字符串。
2. **接缝唯一**：后端只产出 `ConfinedArgv`（改写后的 argv + `enforcement` + `denialSignatures` + `runnerFailureRules` + limits + 匿名文件 + 清理钩子 + 降级 + 归因 tag）。shell 执行器与审批层不得懂平台方言；CLI 只是 SDK 的 JSON 外壳，**不允许第二套逻辑**。
3. **诚实标注**：`enforcement` 必须自报 `full` / `partial` 并列缺口；不允许把 partial 说成 full，不允许因为 partial 就静默降级到无沙箱；结果固定携带 `network: not-isolated`。
4. **安全目标的边界**：要的是**程序意义上的安全**（不乱删乱改、不越界写、不做持久化注入、不经等价 root 的功能通道逃逸、进程树收敛），**不追求个人信息保密** —— 读默认全开且只读；凭据掩码默认关；不做网络隔离；`readScope` 不实现。
5. **强制 deny 集只针对"写"与"功能通道"**，默认处置是 `read-only`；容器 socket 用 `mask`、容器二进制用 `deny-exec`；home 下的条目仅在 home / socket 目录被显式加入可写集时才生成。
6. **提示预算**：沙箱内零提示；只在三类窄集合上问（越过/削弱边界、不可逆外部副作用、命中强制 deny）；不新增命令黑名单式审批；被拒 → **提权申请**（严格更宽、审批先于执行、单次有效、拒绝即终态并告知模型不要绕过）是正常路径。
7. **任务级延续性由任务上下文承载，不由 shell 进程承载**：默认不保留长驻 shell；scratch / cache / cwd / env / 模式 / deny 刷新 / 后台 job 的语义见 §5.5。
8. **平台事实需我方复验**：设计文档里标注"平台事实，需我方 CI 复验"的（Windows SID 与 restricting list 行为、default DACL 管道修复、Store 执行别名 reparse point、PowerShell 退出码语义、macOS `log stream` 归因可行性）**不要当既定结论**，验证后再固化。
9. **失败契约**：runner 自身失败**不启动子进程**，输出固定前缀结构化错误 + 专用退出码（建议 125，避开 126/127）；进程退出码不传命令退出码（命令退出码在结果里）。
10. **不引入第三条执行路径**；迁移期允许新旧双实现并存，但必须配契约测试并写明删除条件。

## 平台与 Shell 要点

- **平台链**：Linux `bwrap → landlock → none`（P0/P1 实际是 `bwrap → none`，landlock 在 P3）；macOS `sandbox-exec` 写作用域 profile；OpenBSD `unveil + pledge`（必须含 `inet`）；FreeBSD `jail / capsicum`；Windows 受限令牌 + DACL + 低完整性 + **Job Object**。
- **不做环境识别**（WSL / 容器 / gVisor / 受限 AppArmor）：一律"真实 profile 探测 + 平台链回退"，探测失败即 fail-closed 并给出可操作原因。WSL2 就是 Linux，没有特殊分支。
- **Windows shell 链**：`pwsh.exe`(7) → `powershell.exe`(5.1) → 内嵌 busybox `sh` → `cmd.exe`。不做方言检测、不做方言改写；需要 POSIX 宿主时调用方显式标记 `requirePOSIX`。
- **PowerShell 专项**（§7.3.1）：`-NoProfile -NonInteractive`；退出码必须显式 `exit $LASTEXITCODE`；引号/换行/非 ASCII 用 `-EncodedCommand`；候选链是纯函数、探测用 `lstat`、探测异常即 false；命令特征提取不得调用真实 PowerShell 求值。
- **多工作区根** `workspaceRoots[]`：1..N 个、模式统一决定读写、沙箱内保持宿主原路径、**不设数量上限**（但 `doctor` 与执行记录要暴露根数量与首次挂载/传播耗时）。
- **读默认全开**意味着"读被拒"不是用例；测试要验证的是"可读且不可写"。

## 目录结构

```
mothx-runner/
  runner/                  # 公开 Go SDK（Request / Policy / Result / Runner / Task）+ doctor + selftest
  cmd/mothx-runner/        # CLI：exec / doctor / selftest / version
  internal/model/          # SDK 与内部实现共享的值类型（公开包以别名再导出）
  internal/policy/         # PolicyIR、路径规范化、冲突检测、强制 deny 集与处置
  internal/capability/     # 能力模型、平台链、协商与降级
  internal/shell/          # 候选链、方言表、探针、参数构造、PowerShell 编码
  internal/confine/        # ConfinedArgv 接缝与 Backend 接口
  internal/env/            # 子进程环境构建（必要变量、非交互注入、消息语言归一化）
  internal/task/           # 任务上下文：scratch/cache/cwd/env/模式，落盘与清扫
  internal/exec/           # 执行器：进程树、IO 限流、超时、异步进程
  internal/backend/        # 平台链注册
    none/                  # 不设防后端
    linuxbwrap/            # bubblewrap 写作用域 profile
    linuxlandlock/         # Linux landlock 写作用域回退（经 shim）
    seatbelt/              # macOS sandbox-exec 写作用域 profile
    openbsdunveil/         # OpenBSD unveil + pledge（经 shim）
    freebsdjail/           # FreeBSD jail（root-only，mount-tree carve）
    windows_token/         # Windows write-restricted token + DACL + Job Object
  internal/winsid/          # Windows 确定性 S-1-4 SID 派生
  docs/notes/
```

`runner/` 是唯一的公开 API 边界；`internal/*` 不得被外部导入，公开包也不得在签名里出现内部类型。

## 工作方式

- **改设计先改文档**：任何与设计文档冲突的实现都要先更新设计文档，并在文档顶部追加 `v2.x 修订` 条目（不修改历史条目）。
- **按阶段推进**：
  - P0：PolicyIR + 平台链/协商 + `ConfinedArgv` 接缝 + 执行器 + 最小任务级 scratch + 公开 SDK + CLI 骨架（`exec` / `doctor` / `selftest`）+ Linux（bwrap 极简 profile）与 macOS（写作用域 profile）。
  - P1：Shell 层、`doctor`、`enforcement`/降级结构化上报、强制 deny 集、提权编排、任务级延续性。
  - P2：Windows（确定性 SID 受限令牌 + 低完整性 + DACL + Job Object；PowerShell → busybox → cmd 链）。**已实现初始版本**：`windows-token` 后端 + shim 启动器 + registry + selftest 的 Windows 命令分支；低完整性默认保持 medium（Low 会阻断既有工作区写入），作为 gap 自报。Windows selftest 已实测通过 multi-root、deny-exec、Unicode/空格/大小写路径、父进程与孙进程 Job 收敛，并确认 hardlink-alias 已知缺口；PATH 完全继承 runner 父环境（该服务实测 PATH 为空，selftest 用绝对 System32 路径）。Windows 上安装 Go 1.26.1 并将源码放到 `D:\usr\mothx-runner\src` 后，`go test ./...` / `go vet ./...` / `go build ./...` 全部通过；`mask` 经 shim spec 实测，受保护文件读取返回 `READ_DENIED`。
  - P3：Linux landlock 回退、OpenBSD unveil+pledge（已实现并实测）、FreeBSD jail（root-only 写作用域 + deny carveout 已实现并实测；mask 文件 fail-closed）、capsicum。
  - P4：可选加固（seccomp + 两阶段自举）、违规归因、资源限制、PTY、审计日志。
  - P5（可选）：凭据掩码 opt-in（已实现）、`session`/`process` 作用域（已实现）、虚拟命令翻译（已实现）。
- **每阶段验收**：适用子集的逃逸用例集 + `mothx-runner selftest`；并确认"没有引入第三条执行路径"。
- **构建与测试**：
  - `go build ./...`、`go vet ./...`、`gofmt -l .`（必须无输出）
  - `go test ./...`；涉及并发与进程生命周期的包用 `go test -race ./internal/exec/ ./internal/policy/ ./runner/`
  - 跨平台编译校验：`GOOS=darwin go build ./...`、`GOOS=windows go build ./...`、`GOOS=freebsd go build ./...`
  - 端到端验证入口：`go run ./cmd/mothx-runner doctor` 与 `go run ./cmd/mothx-runner selftest`（逃逸用例集，CI 在各平台虚拟机里跑同一份）
- **验证环境**：Linux / macOS 用原生 runner；FreeBSD / OpenBSD / NetBSD / DragonFly 用 **QEMU 虚拟机**；Windows 用 QEMU 或原生 runner。统一入口是 `doctor` + `selftest`（JSON 报告）。已实测：macOS 18/0/6、Linux 17/0/7、OpenBSD 17/0/7、FreeBSD 17/0/7、NetBSD none 11/0/13、DragonFly none 11/0/13；NetBSD/DragonFly `failMode=require` 返回 125 拒绝执行。FreeBSD/OpenBSD/NetBSD/DragonFly guest 内的完整 `go test ./...` 也已通过（DragonFly 单元测试进程需 `SHELL=/bin/sh`，产品 selftest 仍按 csh 方言）。DragonFly 在 Linux 宿主 KVM 上实测，arm64 Mac 上的 TCG 未测。

## 实现要点（踩过的坑，改动前先看）

- **消息语言必须固定**：拒绝检测靠匹配命令打印的 errno 文本，而它是本地化的（中文 locale 会把 `Read-only file system` 变成"只读文件系统"，签名直接失效）。`internal/env` 因此丢弃 `LC_ALL`（其值保留到 `LANG`）并固定 `LC_MESSAGES=C`；字符编码不受影响，调用方可用 env overlay 覆盖。
- **沙箱内的 `/tmp` 是任务 scratch 挂载点**：宿主 `/tmp` 下未显式绑定的路径在沙箱内不可见，写入落在 scratch 里。写"写根目录之上"这类用例时，工作区不能放在 `/tmp` 下（selftest 会自动挑 `/var/tmp` 之类的基目录）。
- **deny 覆盖必须排在可写根之后**：bwrap 挂载按目标路径长度排序，父先于子；顺序错了等于没限制。
- **CLI 的 JSON 输出是文本**：SDK 的 `Stdout`/`Stderr` 是原始字节（Go 会编码成 base64），CLI 侧转成 UTF-8 字符串，非 UTF-8 时给 `stdoutBase64` / `stderrBase64` 字段。
- **进程退出码不传命令退出码**：CLI 用 0 表示 runner 正常完成、125 表示 runner 自身失败、1 表示 selftest 有失败、2 表示用法错误；命令退出码在结果里。
- **bwrap 不支持 `deny-exec`**：需要 seccomp，属 P4 可选加固；此时结果自报 `partial` 并列缺口，不要假装完整。
- **单候选链不探测**：探测有副作用且没有仲裁对象，把"不可用"推迟到执行期 fail-closed；`doctor` 不受此约束，它探测全部候选。
- **提权编排的硬约束**（`runner/escalation.go`）：只允许严格更宽（strict → standard → none）、审批先于执行、授权单次有效、拒绝即终态并**持久化到任务状态**（同一命令在无新授权时保持 denied）、统一拒绝标记 `[sandbox: denied under <mode> mode]`。理由与成对约束在执行期校验，不写进工具 schema。
- **CLI 提权由调用方决定**：请求里的 `escalation.approved` 就是审批结果；没有 `--task-id` 时拒绝提权，因为拒绝记录需要落盘。
- **审计只记键名**：`internal/audit` 的记录里环境变量只有 `envKeys`，值永远不写；记录还包含后端、模式、enforcement 与缺口、可写根、是否被拒、是否启动器失败。审计失败不得影响命令路径（JSONL sink 忽略写错误）。
- **资源限制必须走 shim**：runner 不能限制自己，`prlimit(2)` 与已 fork 的子进程有竞态；`mothx-runner shim -- <target...>` 施加 rlimit 后 `exec` 目标。spec 走环境变量、exec 前删除。helper 缺失（`--helper` 或 `PATH` 里的 `mothx-runner`）时降级为 `resource-limits-unavailable`，**不能静默忽略**。`RLIMIT_NPROC` 统计真实用户的全部进程。
- **landlock 的已知限制**（实现确认）：同一 layer 内规则取并集，无法表达"可写根内部的只读挖洞"，所以 landlock 只能提供写作用域；治理文件只读与 `mask` 必须报 `partial` 并列缺口（`deny-entries`），不能假装完整。它需要 shim helper，缺 helper 时该后端不可用。
- **能力协商分必需/偏好**：写作用域是必需（缺了才跳过/拒绝），`deny` 与 `deny-exec` 是偏好（缺了记为 gap 并降为 `partial`，在 `require` 模式下才拒绝）。这样 landlock 这类"只能覆盖一部分"的后端才有意义。
- **有命令在跑时拒绝删除任务**：`Close(true)` / `DeleteTask` 在 `active > 0` 时返回 `ErrBusy`（否则 scratch 会在运行中的命令脚下被 unlink）。结束用 `job.Wait()` 后再删。
- **清扫是显式的**：`SweepTasks(olderThan)` / `doctor --sweep 72h`；不要按 mtime 自动清扫（长命令不更新状态文件），有活跃命令时清扫返回 `ErrBusy`。
- **启动失败也要审计**：prepare/exec.Start 失败会写一条 `Reason=launch-failed` 的审计记录，不能因为没有输出就静默。
- **异步提权**：`StartEscalated` 与同步版共享校验与单次消费。
- **deny 扫描剪枝**：`node_modules`/`vendor`/`.venv`/`target`/`dist`/`build`/`.cache` 等不下降；剪枝目录内的嵌套仓库不被覆盖（已声明）。扫描上限 20000。
- **任务策略不可静默替换**：`Task(id, policy)` 在策略结构（根/额外可写/deny/模式/protectGit/env 模式）不一致时返回 `ErrTaskPolicyMismatch`；换策略用 `DeleteTask`（CLI `--reset`）。工作目录与环境覆盖是可变的，不属于策略身份。
- **`mode=none` 优先于 `failMode`**：显式不设防时不再要求后端强制任何维度，直接选 none 后端。
- **`TMPDIR` 必须命名沙箱内可写路径**：宿主 `TMPDIR` 可能指向只读路径。只有 bwrap 把任务 scratch 挂到 `/tmp`，所以 bwrap 串行用 `/tmp`、并发用 `/tmp/cmd-<tag>`；Seatbelt / landlock / none / Windows 没有挂载命名空间，直接命名宿主 `<scratch>` 与 `<scratch>/cmd-<tag>`。在 macOS 上沿用 `/tmp` 会被 `deny file-write*` 拒绝（实测）。
- **符号链接治理路径**：`.git`/`.mcp.json`/根级启动文件是符号链接时，只有目标仍在根内才保护；指向根外的不跟随。
- **Windows 8.3 短名必须展开**：`policy.Canonical` 在 Windows 调用 `GetLongPathNameW`；PATH/环境给出的短名路径（`ADMINI~1`）与长路径可写根做 containment 会失配，导致 deny-exec 等扫描漏项。
- **strict 模式必须显式 ro-bind 工作区根**：scratch 绑在 `/tmp`，会遮住宿主 `/tmp`；根若在 `/tmp` 下，strict（根不参与可写绑定）会看不见它，`--chdir` 失败。标准模式因根已 bind 不受影响。
- **shell 吞信号**：`bash -c 'kill -TERM $$'` 是 `exited(143)`，不是 `signaled`；只有无 shell 中介或被外部信号杀死才是 `signaled`。不要把 143 当 runner bug。
- **`Denied` 是启发式**：普通权限错误也匹配 errno 方言；不能单凭它断定"沙箱造成"。精确归因留给 P4 的日志/eBPF 通道。
- **macOS 违规归因按进程树对账，不靠 tag**：内核日志是 `(Sandbox) Sandbox: zsh(pid) deny(N) operation target`；profile tag 不会回显（注释 / `-D` / `-f` 三种注入均实测失败）。`internal/attribution` 启动 `log stream`，用 root shell pid 沿 `ps` 的 ppid 链过滤事件；`Violation.Rule` 固定 `kernel-sandbox`。归因是旁路：启动失败/提前退出只报 `unavailable`/`failed`，不影响命令。
- **归因要过滤 shell 启动噪声**：`file-write-data /dev/dtracehelper` 与 `file-write-data /dev/tty` 是 zsh/bash 启动时的探测写，每个命令都有；不过滤会让所有命令都带"违规"。
- **`deny-default` 是 opt-in，且 fail-closed**：策略字段 `profile` 取 `write-scope`（默认）/ `deny-default`；只有 Seatbelt 的 `Caps.DenyDefault` 为真，其它后端收到请求必须报错，不能回退。profile 属于任务策略身份（`checkSamePolicy`）。
- **deny-default 的放行是显式的**：`(deny default)` + `file-read*`、`process-exec`、`process-fork`、`signal (target same-sandbox)`、`process-info*`、`sysctl-read`、`mach-lookup`、`network*`、`file-ioctl`、`ipc-posix*`、`system-socket`，随后再 deny `com.docker.*` 与 TIOCSTI。读/网络/exec 仍是显式放行，不谎报隔离。
- **setuid 在 deny-default 下必然失败**：内核报 `forbidden-exec-sugid`，SBPL 无放行操作，`/bin/ps` 等工具不可用；这是该 profile 的有意取舍。
- **macOS 必须放行 confstr 临时目录**：`mktemp`/`xcrun`/git 用 `_CS_DARWIN_USER_TEMP_DIR` 而非 `$TMPDIR`；runner 把父进程 `TMPDIR` 规范后加入 `CacheDirs`（结果 `writableRoots` 可见），否则默认与 deny-default profile 下都会 EPERM。
- **凭据掩码默认关**：`credentialMask[]` 路径复用 `mask`（读/写都拒绝），可作用于工作区根之外；只对当前存在的条目生成，命令每条重新解析。`credentialMaskEnv[]` 在 `env.Build` 之后删除变量，覆盖 inherit 与请求 overlay。两者进入任务策略身份；不做 sentinel 副本、MITM 代理。
- **同路径 deny 要按强度排序**：`read-only` < `deny-exec` < `deny` < `mask`；mount 后端后者覆盖前者，否则 mask 会被 read-only 反转。
- **归因回补只按已知路径**：短命子进程的拒绝事件可能在 `ps` 检查前退出；`Monitor.Recover` 用命令时间窗 + 已知 deny/mask 路径做 `log show` 回补，不按时间窗泛收，避免把上一条命令的事件算进来。
- **`scope` 进入任务策略身份**：`command`（默认）/ `session` / `process`；结果与审计都带 scope。
- **session 是 SDK-only 的持久 POSIX shell**：任务 scratch 内 FIFO 作 stdin，命令文件 source 进当前 shell（cwd/export 延续），输出写 scratch 文件后读回；超时/`exit` 杀 shell、下条命令重建；deny 集固定 → `session-deny-stale` gap/degradation；异步 job、提权、process-wide 限制不支持；Windows 与 CLI 拒绝（CLI 一条命令一个进程）。
- **session 的 stdin 必须用 FIFO + `*os.File`**：`io.Pipe` 会让 os/exec 的 stdin copier 与 `cmd.Wait` 互相等待，shell `exit` 时直接死锁；FIFO fd 直传没有 copier。关闭会话时删 FIFO。
- **process 是 launcher 作用域**：只包裹经 runner 启动的长驻进程树，不包裹 runner 自身或边界外的文件工具/MCP。
- **macOS 的 per-user 临时目录在可写集里**：因此测试里的“根外目录”不能用 `t.TempDir()`（它也在这个临时目录下）；用 `/var/tmp` 之类的独立目录。
- **虚拟命令翻译走同一条执行路径**
- **无 enforcing backend 的 BSD 上 runner 单元测试要 skip 而非 fail**：NetBSD/DragonFly 只有 none，strict-mode 的 `failMode=require` 会返回错误，virtual 的 mask 用例也依赖 deny 能力；测试应按 `runtime.GOOS`/`EnforcementGaps` 跳过，而不是把“该平台没有后端”当成缺陷。
- **csh/tcsh 的 selftest 方言**：output-truncation 等用例必须用 csh 语法（如 `repeat 500 echo ...`），不能用 POSIX 的 `i=0; while ...`；否则在 DragonFly（默认 `/bin/csh`）上报 Illegal variable name，误判为测试失败。：`Task.VirtualRead/Write` 把结构化操作翻译成固定 `/bin/sh -c '/bin/cat "$1" > "$2"'`，路径用 argv 位置参数、数据经 scratch 文件；不拼 shell 文本。`virtualCommands` 默认关、进入任务策略身份；仅 POSIX / `scope=command`，Windows/session/RunOnce 拒绝，单次读上限 64MiB。CLI 用 `virtual` 对象并要求 `--task-id`，输出 `data`/`dataBase64`。
- **FreeBSD jail 的 jexec 不保留 cwd**：`jexec` 进入 jail 后 cwd 变 `/`；`confine.Request.Dir` 传任务工作目录，freebsd-jail 用 `/bin/sh -c 'cd "$1" || exit 125; shift; exec "$@"'` 恢复，路径只作位置参数。
- **OpenBSD `/var/tmp` 是符号链接到 `/tmp`**：测试 workspace 与 `selftestBaseDir` 必须跳过符号链接候选；否则策略的“符号链接可写根拒绝”会把测试自己挡掉。OpenBSD 单元测试的 `newTestRunner` 需自动构建 helper（unveil 后端经 shim）。
- **OpenBSD backend 经 shim 施加 unveil+pledge**：基础 `/` 给 `rx`，可写根 `rwxc`，read-only `rx`，mask `""`，deny-exec `r`；实测后序更具体规则可加/减权限。pledge 的 `execpromises` 传真实 promise，shim 自身加 `error` promise 防止 Go runtime 线程被 pledge 杀进程；helper 缺失 fail-closed，自报 `partial` + `hardlink-alias`。
- **shim 失败规则不能用裸前缀**：`applyShim` 不再追加 `mothx-runner/shim: ` 通配规则；策略拒绝 exec 时 shim 也打印同一前缀（`permission denied`），裸规则会把 deny-exec 误报成 `launcherFailed`。由后端给出具体失败前缀（unveil/pledge/setrlimit/resource 等）。
- **FreeBSD jail 必须逐层 carve，且 jail root 要冻成只读 tmpfs**：父 nullfs 挂载内再挂子 nullfs 会 `Resource deadlock avoided`。只挂与可写根无关的兄弟路径为 ro，沿包含可写根的祖先递归，可写根最后 rw；jail root 先挂 tmpfs、创建完 mount target/符号链接后 `mount -u -o ro` 冻结，否则 carve 祖先目录可写（实测 `write-above-root` 与虚拟越界写会逃出）。staging 目录放在 `/var/tmp` 且不能被可写根包含。deny：read-only 自挂 `null-ro`、deny-exec 自挂 `null-ro-noexec`、mask 目录 tmpfs 空视图（gap `mask-directory-empty-view`），mask 文件 fail-closed。root-only；Caps `DenyEntries/DenyExec=true`；FreeBSD guest selftest 17/0/7。
- **SDK 不得在公开签名里暴露 internal 类型**：`Options.Auditor` 用公开的 `runner.Auditor`，记录类型是 `runner.AuditRecord`（内部 `audit.Record` 的别名），并提供 `runner.AuditorFunc`；internal 适配只留在 `runner` 包内部。可运行示例在 `examples/sdk`。
- **拒绝签名必须大小写无关**：zsh 把 errno 打印成小写 `operation not permitted`，bash 与 `cat` 打印 `Operation not permitted`。签名匹配忽略大小写，否则 macOS 默认 shell（zsh）下的 `Denied` 永远为 false（实测）。
- **Seatbelt 启动器失败规则不能只写 `sandbox-exec: `**：policy 拒绝 `execvp` 时输出 `sandbox-exec: execvp() of '…' failed: Operation not permitted`，与启动器自身错误同前缀。只匹配 profile 解析/应用错误（`syntax error`、`illegal argument`、`unbound variable`、`invalid `、`sandbox_apply:`），否则 `deny-exec` 会被误报为 `launcherFailed`（实测）。
- **hardlink 别名缺口在 macOS 也成立**（实测）：可写根内指向根外文件的硬链接，通过根内路径写入会修改根外同一个 inode；selftest 的 `hardlink-alias` 在 macOS 报 skip（已知缺口确认）。Seatbelt 因此自报 `enforcement: partial` + gap `hardlink-alias`，与 Windows 一致（见设计文档 v2.22）。
- **`--unshare-user` 的 uid**：非 root 调用者映射为自身 uid（不是 0）；`--cap-drop ALL` 后 `CapEff` 为 0，宿主 pid 在沙箱内不可见。

## 明确不做的事

- 不做网络隔离、不做域名 allowlist 与本机代理。
- 不做读限制（`readScope` 仅预留字段）、不默认开启凭据掩码、不做 MITM 代理替换。
- 不做命令风险判定与审批（上层职责）。
- 不把持久 shell 作为默认；不做 `session` / `process` 作用域（后置可选）。
- 不为工作区根设数量上限、不静默截断。
- 不在其他语言做 SDK 绑定（CLI 接入即可）。
- 不把 seccomp / 两阶段自举放进 MVP（属 P4 可选加固）。
- 不在文档或注释里写"照抄某家"；业界方案只作证据，取舍理由从本项目约束推导。

## 文档约定

- `docs/notes/` 下用"日期 + 主题"命名（如 `20261213-sandbox-executor-design.md`）。
- 设计文档顶部维护 `v2.x 修订` 列表：只追加，不改写历史条目。
- 引用调研报告时写 `报告 §x.y`，避免与设计文档自身章节混淆。
