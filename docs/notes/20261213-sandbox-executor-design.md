# 跨平台沙盒 + 执行器设计方案（mothx-runner）v2

- 日期：2026-12-13（v2）
- 状态：方案草案，待评审（本文只描述设计，不含实现代码）
- 范围：macOS / Linux / FreeBSD / OpenBSD / NetBSD / DragonFly BSD / Windows 的命令沙盒与进程执行
- 输入：v1 草案 + [`sandbox-shell-调研报告.md`](./sandbox-shell-调研报告.md)（Codex / Claude Code sandbox-runtime / Gemini CLI / **DeepSeek Harness（dsh）** / SWE-agent / OpenHands / Devin / Aider / OpenCode 的源码级调研，以及 CSA GuardFall 实测结论）
- 引用约定：`报告 §x.y` 指调研报告章节；未加前缀的 `§N` 指本文章节
- v2.1 修订：网络策略由"三档 + 预留 allowlist"改为**默认开放、隔离可选**（不做域名 allowlist 与代理），理由与补偿控制见 §5.4
- v2.2 修订：移除"高风险网络命令审批提示清单"，确立**提示预算**原则（沙箱内零提示，审批必须稀缺），见 §1.5
- v2.3 修订：**当前阶段不做网络隔离** —— 不实现 `net=off`、不做 allowlist 与代理；策略模型不设网络字段，后端不施加任何网络限制，见 §5.4
- v2.4 修订：综合各家后的**自主取舍**（理由均从本项目目标推导，业界方案只作证据，见 §3.1）—— ①项目目的写进定位（**让 agent 更顺地执行 + 控制影响范围**，见 §1.0）；②接缝返回"怎么启动 + 怎么判断失败"，平台方言不外泄（§4.2）；③`enforcement` 必须自报；④Linux / macOS 默认写作用域 profile，seccomp 与两阶段自举降为可选加固；⑤Windows 用确定性 SID + Job Object；⑥提权路径并入提示预算
- v2.5 修订：新增**任务级延续性**（§5.5）—— 一个任务内多次起 shell 时，文件/缓存/cwd/env/后台 job/治理文件如何延续；核心是"延续性由任务上下文承载，不由 shell 进程承载"
- v2.6 修订（评审意见）：去掉"照抄某家"的表述、字段名与清单，各处改为**从本项目约束推导**；平台事实（Windows SID 行为、Store 别名 reparse point 等）标注为**需我方 CI 复验**；新增 §3.1 明确列出与各家的关键差异
- v2.7 修订（评审意见）：去掉 WSL1/WSL2 特殊处理 —— WSL2 就是 Linux，走同一条 Linux 路径；WSL1 之类的环境不做识别，一律靠真实 profile 探测 + 平台链回退（失败即 fail-closed）
- v2.8 修订（评审意见）：明确安全目标是**程序意义上的安全**（不乱删乱改、不越界、不逃逸），不是个人信息的绝对保密 —— 读默认全开且只读；强制 deny 集改为带处置方式（默认 `read-only`，仅功能通道用 `mask`/`deny-exec`）；凭据掩码降为默认关闭的 opt-in；`readScope` 降为预留字段
- v2.9 修订（评审意见）：支持**多工作区根**（`workspaceRoots[]`，1..N 个，模式统一决定读写），取代单一 `projectDir`；`allowRead/allowWrite` 收敛为 `extraWritable[]`；补充多根的规范化、cwd 校验、各后端落地与测试
- v2.10 修订（评审意见）：工作区根**不设数量上限**；改为把成本暴露出来（`doctor` 与执行记录显示根数量与首次挂载/ACE 传播耗时），异常多时给 warning 而不是拒绝
- v2.11 修订（评审意见）：Windows shell 链定为 **PowerShell 优先 → 内嵌 busybox → cmd.exe 兜底**；补充 PowerShell 作为首选宿主的专项要求（候选链纯函数、`lstat` 探测、退出码与错误流语义、`-NoProfile` 取舍、不依赖真实 PowerShell 做判定）
- v2.12 修订（评审意见）：A 组定案（强制 deny 集缩减、Git 授权边界、mode/failMode 拆分、删 `tmp`、最小 scratch 进 P0、**SDK + CLI 双外壳**），**提权申请作为一等能力**；B 组给出具体做法；C 组验证方式定为 **QEMU 虚拟机 + `selftest` CLI**；新增 §1.6 说明项目形态与两种接入模式
- v2.13 修订（实现期实测回写）：①固定 `LC_MESSAGES=C` 并丢弃 `LC_ALL`（否则拒绝方言被本地化，签名失效）；②明确沙箱内 `/tmp` 是任务 scratch 挂载点；③CLI 的 JSON 结果以 UTF-8 文本输出 `stdout`/`stderr`，非 UTF-8 走 base64 字段
- v2.14 修订（实现进度）：**P0 与 P1 已实现并通过测试** —— 含提权编排（严格更宽校验、审批先于执行、单次有效、拒绝即终态且持久化、统一拒绝标记）与任务级延续性；P2–P5 未开始
- v2.15 修订（实现进度）：**审计日志已实现**（结构化记录、环境变量只记键名、JSONL 输出、CLI `--audit`）；并在评估 landlock 时确认一条限制 —— 同一 layer 内规则取并集，无法表达"可写根内部的只读挖洞"，landlock 只能给写作用域 + mask，治理文件只读必须报 `partial`
- v2.16 修订（实现进度）：**资源限制已实现**（`mothx-runner shim` 自举 + rlimit：nofile / fsize / cpu / as / nproc / core，可选 `no_new_privs`）；CLI 请求的 `limits` 改为嵌套对象；helper 缺失时降级并上报，不静默忽略
- v2.17 修订（实现进度）：**landlock 后端已实现**（Linux L2，经 shim 施加；只给写作用域 + 只读 carve-out 缺口）；链变为 `bwrap → landlock → none`；能力协商改为**必需（写作用域）+ 偏好（deny/deny-exec）**——偏好的缺失记为 gap 而不是跳过后端
- v2.18 修订（Linux 充分性测试）：补了一组真实 bwrap 行为测试（退出码/信号、stdin、流分离与截断、多根、rename/硬链接、pid ns 与 capability、locale、unicode 路径、嵌套仓库 deny 刷新、cwd/模式切换、rlimit、fork 炸弹、linger 孙进程、并发、异步 job、网络可达），并修掉一个真实 bug（strict 模式下 scratch 覆盖 /tmp 会隐藏 /tmp 下的工作区根）
- v2.19 修订（Linux 修复第二批）：①治理路径若是符号链接，只在目标仍在根内时保护；②任务策略身份化（用已有 task id + 不同策略 → 报错，新增 `DeleteTask` / CLI `--reset`）；③`mode=none` 不再受 `failMode=require` 影响；④`TMPDIR` 始终指向沙箱内（并发命令用 `/tmp/cmd-<id>` 私有子目录）
- v2.20 修订（实现进度：Windows P2）：**windows-token 后端已实现** —— 确定性 `S-1-4` SID、write-restricted token（`WRITE_RESTRICTED | DISABLE_MAX_PRIVILEGE`）、restricting list（logon SID + Everyone + 写 SID）、default DACL 合并写 SID、写 ACE 与 deny ACE 的传播、Job Object（`KILL_ON_JOB_CLOSE` + 进程/内存/CPU 上限，不设 breakaway）；由 shim helper 以扩展 `CreateProcessAsUser` 启动（Windows 无 exec）。实现期确认一条与低完整性有关的约束：**默认保持 medium 完整性**，因为降到 Low 会因强制标签阻断对既有 medium 工作区文件的写入，而把工作区标签降到 Low 需要 `SeSecurityPrivilege`；该缺口与硬链接别名、读不设防一起自报 `partial`，Low 作为显式 opt-in 保留。平台事实仍需 Windows CI 复验
- v2.21 修订（Windows 实测回写）：在真实 Windows 主机上跑通 `windows-token` 的 `selftest` 扩展集（17 passed / 0 failed / 2 skipped：network 与已知 hardlink 缺口）。新增并通过：multi-root、deny-exec（通过 PATH 注入假 `docker.exe` 验证 deny ACE）、Unicode/空格/大小写路径、父进程与 `start /b` 孙进程的 Job 收敛；hardlink-alias 在 Windows 与 Linux 上都被实测确认（skip 自报，不当作通过）。实测确认：Job Object 能同时收敛直接目标和孙进程；deny-exec 生效；ACL 首次传播后后续命令跳过重复施加。发现一条环境事实：该主机上 tasker serve 的 PATH 为空，沙盒内裸 `cmd.exe`/`ping` 不可解析；PATH 完全由 runner 父环境传入（符合 §8.4 的约定），selftest 改用绝对 `COMSPEC`/System32 路径，真实使用应在启动 serve 前提供正常 PATH 或用任务 env 显式补 PATH；另外 Windows 上 `policy.Canonical` 现调用 `GetLongPathNameW` 展开 8.3 短名（否则 PATH 扫描得到的 `ADMINI~1\...\docker.exe` 与长路径写根 containment 失配，deny-exec 会漏项）。用 Linux 交叉编译的 Windows 测试二进制实测 runner / shim / windows-token / exec / policy / shell / winsid / task / env / CLI 共 10 个包全部 PASS。网络实测：在沙盒内用 runner exec 连接 127.0.0.1:9，返回 actively refused（而不是 access denied），确认未被切断；gotest/build/vet 因该主机无 Go 工具链、--source 又指向纯二进制目录而未运行，单元测试改用交叉编译的 Windows 测试二进制；随后在 Windows 上安装 Go 1.26.1 并把源码解压到 `D:\usr\mothx-runner\src`，`go test ./...` / `go vet ./...` / `go build ./...` 全部通过。另用 shim 级 spec 验证 `mask`：受保护文件读取返回 `READ_DENIED:拒绝访问`，测试后已清理 mask 目录
- v2.22 修订（macOS 实测回写）：在 macOS 26.5 / Apple Silicon 上跑通 Seatbelt `selftest`（13 passed / 0 failed / 6 skipped；skip 为 5 个 Windows 专项 + 已确认的 hardlink 缺口）。①`TMPDIR` 语义修正为"命名后端可见的 scratch"：只有 bwrap 把 scratch 挂到 `/tmp`，Seatbelt / landlock / none / Windows 使用宿主 `<scratch>`（此前 macOS 上 `/tmp` 不在可写集，所有临时文件写入被拒）；②拒绝签名改为大小写无关（zsh 打印小写 errno，此前 macOS 默认 shell 下 `Denied` 失效）；③Seatbelt 启动器失败规则收窄（`sandbox-exec: execvp() of …` 是 policy 拒绝，不再误报 `launcherFailed`）；④Seatbelt profile 增加 `(deny mach-lookup (global-name-prefix "com.docker."))` 与 TIOCSTI 的 `file-ioctl` 拒绝；⑤hardlink 别名缺口在 macOS 同样成立，Seatbelt 因此自报 `enforcement: partial` + gap `hardlink-alias`（与 Windows 对齐），不再自报 `full`
- v2.23 修订（macOS 违规归因）：macOS 的违规归因已实现并实测通过。①内核日志格式为 `(Sandbox) Sandbox: zsh(pid) deny(N) operation target`，订阅谓词是 `process == "kernel" AND eventMessage CONTAINS "Sandbox:"`；②profile tag 不会出现在内核日志（注释 / `-D` / `-f` 三种注入均实测不回显），因此弃用 ENDSWITH tag，改为按 root shell pid 的进程树对账；③`Violation.Rule` 记为 `kernel-sandbox`（内核不暴露规则名），`Operation` / `Path` / `Time` 为真实事件；④过滤 `/dev/dtracehelper`、`/dev/tty` 的 shell 启动噪声；⑤归因是旁路：`log stream` 启动失败或提前退出只会得到 `unavailable` / `failed`，绝不阻塞命令
- v2.24 修订（macOS deny-default profile）：可选的 `deny default` 高安全 profile 已实现并通过实测（selftest 14 passed / 0 failed / 6 skipped）。①策略新增 `profile`（`write-scope` 默认 / `deny-default` opt-in），profile 进入任务策略身份；只有 Seatbelt 的 `Caps.DenyDefault` 为真，其它后端在显式请求该 profile 时 fail-closed，不回退到写作用域或无沙箱。②实现采用 `(deny default)` + 显式放行：`file-read*`、`process-exec`、`process-fork`、`signal (target same-sandbox)`、`process-info*`、`sysctl-read`、`mach-lookup`（随后再 deny `com.docker.*`）、`network*`、`file-ioctl`（随后再 deny TIOCSTI）、`ipc-posix*`、`system-socket`；写作用域与 deny 条目规则不变。③setuid 二进制无法执行（内核报 `forbidden-exec-sugid`，SBPL 无放行手段），例如 `/bin/ps` 在 deny-default 下失败；这是该 opt-in profile 的有意取舍。④`mktemp` / `xcrun` / git 使用 Darwin `confstr(_CS_DARWIN_USER_TEMP_DIR)` 而不是 `$TMPDIR`，因此 macOS 上把父进程的 per-user 临时目录加入派生可写基础设施（`CacheDirs`），并在 `writableRoots` 中如实列出；这也修好了默认 profile 下同类命令的兼容性。⑤Linux 上显式 `deny-default` 已由 selftest 实测 fail-closed（skip 并给出原因）
- v2.25 修订（凭据掩码 opt-in）：凭据掩码已实现并实测通过（selftest 15 passed / 0 failed / 6 skipped）。①策略新增 `credentialMask[]`（路径）与 `credentialMaskEnv[]`（环境变量名），默认都为空，默认行为保持"凭据可读、只读"；两者进入任务策略身份。②文件掩码复用已有的 `mask` 处置：路径规范化后仅对当前存在的条目生成 `mask`（`subpath` 语义；文件读取与写入都拒绝），即使路径在工作区根之外也生效；命令每条重新解析，后来出现的凭据文件从下一条命令起被掩码。③环境掩码在 `env.Build` 之后按键名删除变量，覆盖 `inherit` 与请求 overlay；audit 仍只记键名。④不实现 sentinel 副本与 MITM 代理。⑤归因补充 `Recover` 回补：短命子进程（如 `cat`）的拒绝事件可能在父子关系被检查前退出，此时按已知 deny/mask 路径与命令时间窗用 `log show` 回补，避免跨命令串事件
- v2.26 修订（scope=session / process）：三种作用域已实现并实测（macOS selftest 17 passed / 0 failed / 6 skipped；Linux 16 / 0 / 7）。①策略新增 `scope`（`command` 默认 / `session` / `process`），进入任务策略身份，结果与审计记录都带 scope。②`session` 用任务 scratch 内的 FIFO 保持一个 POSIX shell 长驻：命令文件 source 进当前 shell，因此 cwd / export 跨命令延续；stdout/stderr 落在 scratch 文件后读回，不流式；超时或 `exit` 会杀掉 shell，下一条命令重建；deny 集在会话开始时固定（自报 `session-deny-stale` gap/degradation）；异步 job、提权与 process-wide 资源限制不支持（显式报错/降级）；Windows 与 CLI 不支持（CLI 一条命令一个进程，session 仅 SDK 可用）。③`process` 是 **launcher 作用域**：包裹经 runner 启动的长驻进程树，不包裹 runner 自身或边界外的文件工具/MCP；强制 deny 集照常生效。④session 关闭/任务 Close/SetMode/SetCwd/SetEnv 都会停止 shell；FIFO 与命令文件随会话清理
- v2.27 修订（虚拟命令翻译）：P5 的虚拟命令翻译已实现并实测。①策略新增 opt-in `virtualCommands`（默认 false，进入任务策略身份）。②SDK 提供 `Task.VirtualRead` / `Task.VirtualWrite`；CLI 通过 `virtual: {"op":"read|write","path":...,"data|dataBase64":...}` 且要求 `--task-id`，两者共用 SDK 逻辑，没有第二套执行路径。③翻译是固定的 POSIX 原语 `/bin/sh -c '/bin/cat "$1" > "$2"'`，路径作为 argv 位置参数传入，不做 shell 插值；读结果与写输入都通过任务 scratch 文件传递。④虚拟读仍遵守 mask/credentialMask（读默认全开是契约）；虚拟写遵守写作用域、deny 集、profile、deny-default 与凭据掩码。⑤仅 POSIX / `scope=command`；Windows、session、RunOnce 显式拒绝；单次虚拟读上限 64MiB。⑥selftest 增加 `virtual-commands`（macOS 18 passed / 0 failed / 6 skipped，Linux 17 / 0 / 7）
- v2.28 修订（SDK 可用性）：`Options.Auditor` 从内部类型改为公开的 `runner.Auditor`，并提供 `runner.AuditRecord`（公开别名）与 `runner.AuditorFunc`，SDK 调用方不再需要（也无法）导入 internal 包；新增可运行的 `examples/sdk`（覆盖 command/session/process、虚拟读写、凭据掩码、deny-default、审计与提权示例）
- v2.29 修订（OpenBSD 实测与实现）：OpenBSD 7.9 arm64 在 QEMU/HVF 中完成安装并实测，`openbsd-unveil` 后端已实现：①基于 `unveil(2)` 的路径表：`/` 给 `rx`（读+执行），每个可写根给 `rwxc`，`read-only` 给 `rx`，`mask` 给空权限，`deny-exec` 给 `r`（可读不可执行）；实测**更具体的后序规则可以加权限也可以减权限**，修正了旧稿"unveil 不可撤销、deny 只能靠不 unveil"的假设。②`pledge(2)` 在 shim 中完成：shim 自身加 `error` promise（Go runtime 的线程可能触发未列出的 syscall，返回 ENOSYS 而不是杀进程），`execpromises` 把真实 promise（含 `inet`）交给目标。③后端经 shim 施加，helper 缺失即 fail-closed；自报 `enforcement: partial` + gap `hardlink-alias`。④OpenBSD guest selftest：17 passed / 0 failed / 7 skipped（skip 为 5 个 Windows 专项、deny-default 与 hardlink 已知缺口）；⑤修正 `applyShim` 原先追加的裸 `mothx-runner/shim: ` 通配规则：策略拒绝 `exec` 时 shim 也打印该前缀，会被误报为 `launcherFailed`；现在由各后端给出具体失败前缀，OpenBSD 的 deny-exec 正确报 `denied` 而不是启动失败。FreeBSD 仍为 none（jail/capsicum 未实现），NetBSD/DragonFly 仍为 none
- v2.30 修订（FreeBSD 后端实现）：FreeBSD `freebsd-jail` 后端已实现（root-only，write scope 部分）：①不把 `/` 整体 nullfs 挂进 jail root，而是**逐层 carve**：只挂与可写根无关的兄弟路径为 `nullfs -o ro`，沿包含可写根的祖先目录递归，可写根最后挂 `nullfs -o rw`；这样避开 FreeBSD 在“父 nullfs 内再挂子 nullfs”时的 `Resource deadlock avoided`。②每命令建立独立 jail root（`/var/tmp/mothx-jail-*`）、挂载 `/dev` devfs 与 `/proc` procfs、符号链接按原 target 复制，然后 `jail -c ... persist=1`，命令以 `jexec <name> <argv>` 启动；结束后 `jail -r`、逆序 `umount -f`、删 root。③仅 root 可用，非 root 时探针失败回退 none；占位目录若落在可写根内直接拒绝。④暂时只强制写作用域；仅读/`mask`/`deny-exec` 不在挂载布局中表达，`Caps.DenyEntries/DenyExec` 为 false，结果自报 gap `deny`、`deny-exec`、`hardlink-alias`。⑤单元测试覆盖 carve 决策（祖先不整体挂载、staging 目录跳过、staging 落在可写根拒绝、符号链接保留）；FreeBSD guest 运行时实测在 Mac tasker 恢复后补做，本轮未把未实测写成通过
- v2.31 修订（FreeBSD 实测修复）：FreeBSD 14.5 arm64 guest 实测 `freebsd-jail`：`doctor` 后端 available，`selftest` 14 passed / 0 failed / 10 skipped（skip 为 deny/deny-exec 不支持、deny-default、hardlink、Windows 专项），jail/mount 清理后无残留。实测发现并修复一个关键漏洞：只靠 nullfs carve 时，**jail root 中为 carve 祖先创建的普通目录是可写的**（宿主 jail root 目录），导致 `write-above-root` 与虚拟命令越界写成功；现在先把 jail root 挂成 tmpfs，创建完 mount target/符号链接后 `mount -u -o ro` 冻结 tmpfs，再挂子挂载。这样祖先目录不可写，写作用域成立。当前仍只强制写作用域；`deny`/`deny-exec` 未表达，按 gap 自报
- v2.32 修订（FreeBSD deny carveout）：FreeBSD `freebsd-jail` 补齐 deny 处置：①可写根内/外的 `read-only` 用在同一路径上自挂 `nullfs -o ro`（源和目标都取 jail 内路径；可写根整体 rw 挂载不被破坏），写拒绝、读保留；②`deny-exec` 用自挂 `nullfs -o ro,noexec`（实测 `execvp: Permission denied`，结果 `denied=true`、`launcherFailed` 不置位）；③`mask` 目录用 tmpfs 覆盖，内容不可见但目录本身仍可 `readdir`（空目录视图），结果自报 gap `mask-directory-empty-view`；④`mask` 文件无法用该挂载机制可靠拒绝读，选择 **fail-closed** 并报错提示改为 mask 目录，不静默放行。⑤Caps 升为 `DenyEntries/DenyExec=true`；FreeBSD guest selftest 17 passed / 0 failed / 7 skipped（deny-default、hardlink、5 Windows）；credential-mask selftest 改为目录，覆盖跨后端 mask 目录语义
- v2.33 修订（NetBSD 实测）：NetBSD 10.2 arm64（evbarm-aarch64 gzimg）在 QEMU/HVF 中启动，root SSH 可用；`doctor` 正确报告只有 `none`，提示 no backend can enforce write scope；`selftest` 11 passed / 0 failed / 13 skipped（skip 均为无 enforcing backend 或 Windows 专项），functional 用例（读写、scratch、超时、异步 job、session、process、virtual）通过；`failMode=require` 时 runner 拒绝启动并返回 125，未静默无沙箱执行。DragonFly 只有 x86_64，需 arm64 Mac 上 TCG 模拟，未在本轮测试；NetBSD 仍按 §6.4 的 none + 明确降级处理
- v2.34 修订（DragonFly 实测）：DragonFly 6.4.2 x86_64 在 Linux 宿主 QEMU/KVM 下启动（TCG 在 arm64 Mac 上未测），root SSH 可用；`doctor` 正确报告只有 `none`，默认 shell 为 `/bin/csh`；`selftest` 11 passed / 0 failed / 13 skipped；`failMode=require` 返回 125 拒绝执行。实测中发现 `output-truncation` 用例用 POSIX shell 语法导致 csh 下 `Illegal variable name`，已让 selftest 在 csh/tcsh 下改用 `repeat 500 echo 0123456789`；这是测试脚本方言问题，不是后端失败。DragonFly 仍按 §6.4 的 none + 明确降级处理
- v2.35 修订（BSD guest 全量 Go 测试）：在 FreeBSD 14.5 与 OpenBSD 7.9 guest 内安装 Go 1.26.1 并跑完整 `go test ./...`（含 vendor 的 x/sys），均通过；期间修复：①FreeBSD `jexec` 进入 jail 后 cwd 变为 `/`，`Confine.Request` 新增 `Dir`，freebsd-jail 用固定 `/bin/sh -c 'cd "$1" || exit 125; shift; exec "$@"'`（目录作为位置参数）恢复任务工作目录；②virtual 的凭据掩码用例改用目录掩码，与 FreeBSD mask 文件 fail-closed 语义一致；③OpenBSD 的 `/var/tmp` 是指向 `/tmp` 的符号链接，测试 workspace 与 selftestBaseDir 跳过符号链接候选并对兜底路径做 canonical 化；④OpenBSD 单元测试的 newTestRunner 自动构建 shim helper（openbsd-unveil 必须经 helper 施加）。FreeBSD selftest 17/0/7、OpenBSD selftest 17/0/7 复测通过
- v2.36 修订（NetBSD / DragonFly 全量测试）：NetBSD 10.2 arm64 与 DragonFly 6.4.2 x86_64 guest 内同样安装 Go 1.26.1 跑完整 `go test ./...`，均通过（DragonFly 测试进程设 `SHELL=/bin/sh`，因为单元测试命令按 POSIX 方言编写；产品 selftest 仍按默认 `/bin/csh` 方言运行）。修复测试可移植性：①strict-mode 在 netbsd/dragonfly 这种只有 none 的系统上遇到 `fail mode require` 改为 skip；②virtual 的凭据掩码用例在后端 gaps 含 `deny` 时 skip，不再在 landlock/none 上误报；③新增 gapsContain 辅助避免与 Linux 测试的 hasGap 冲突。NetBSD/DragonFly selftest 11/0/13 不变

- v2.37 修订（构建缓存）：落实 第 5.5 节 的任务级缓存。实际使用隔离后端时，按工具约定把通用 XDG、Go 编译、Node 包管理器、Python 包管理器和原生编译器缓存指向任务的私有缓存目录。任务和单次请求可显式覆盖环境变量，凭据掩码最后生效。宿主缓存不自动进入可写集；不替换 HOME、工具链安装目录或兼有配置与凭据的目录。请求级工作目录只作用于本次命令，不改变任务 cwd。

- v2.38 修订（进程能力与托管计划）：增加 SDK Job 能力声明和 doctor 投影。承载方式与沙箱作用域分开；远程托管纳入后续计划，未启用。见 §1.4 和 §8.2。

- v2.39 修订（本地 exec-server v1）：Linux 私有 stdio 连接托管一个 Run，复用 SDK Task/Job。按连接约束策略、幂等启动和写入、分页读输出，断开时取消和回收。见 §8.2.1。

- v2.40 修订（本地绑定配置）：v1 增加显式 --bound 启动，可信父进程在私有管道上一次性传递限制与环境。配置摘要绑定本连接，不能用普通握手降级。见 §8.2.2。

- v2.41 修订（本机会话常驻）：Linux 私有控制连接按需分配独立绑定通道，仅复用 Runner 服务进程，不复用任务。见 §8.2.3。

- v2.42 修订（按需 SSH 子系统）：Linux 远端从管理员预设目标与工作区建立一次性连接，客户端不能上传环境或改变策略上限。见 §8.2.4。
- v2.43 修订（会话常驻 SSH 子系统）：私有 SSH 连接持有租期，受限逻辑通道复用现有执行协议，见 §8.2.5。
- v2.44 修订（本地绑定 PTY）：Linux bwrap 托管可显式协商逐行输入的独立伪终端，见 §8.2.6。
- v2.45 修订（宿主单二进制）：公开 `runner.RunExecServerCLI`，宿主与独立 CLI 共用启动参数、信号处理、错误和退出码，见 §8.2.1。
- v2.46 修订（服务就绪查询）：仅本地按需绑定的受信 SDK 宿主可注入固定检查，默认不声明能力，见 §8.2.7。
- v2.47 修订（Unix 就绪探针）：Linux SDK 支持固定端点、固定请求、有限响应的检查函数，仅模拟验证，见 §8.2.8。
- v2.48 修订（受信目标）：宿主配置、目录权限、进程实例与套接字共同绑定，见 §8.2.9。
- v2.49 修订（宿主配置生命周期）：先撤销再重启，原子发布新实例且拒绝覆盖，见 §8.2.10。
- v2.50 修订（发布者异常退出）：受管 v2 使用配置文件 OFD 写锁作为发布存活条件，目录同步前不可用，见 §8.2.11。
- v2.51 修订（v0.0.5）：受管配置锁定发布时的工作区和服务实例，提供只加载受管配置的入口，见 §8.2.12。
- v2.52 修订（v0.0.5）：本地按需查询专线，见 §8.2.13。

## v2 变更摘要

| 变更 | 依据（调研报告章节） |
| --- | --- |
| 架构升级为"策略即数据 + argv 包装 + spawn 层无感知"；**两阶段自举 + seccomp 降为可选加固** | §9.5、§10.2：最优雅的实现都是策略层产出结构化数据、OS 机制负责强制，两层之间没有字符串接口 |
| 新增"审批层 vs 沙箱层"两层模型与"只包 shell"的包裹范围 | §1、§4.1、§10.9 |
| 新增作用域 `command / session / process` | §3.1（Codex Windows 是 session launcher）、§4.6（srt 可包整个进程） |
| PolicyIR 增加持久化保护集、容器 socket 保护集（带处置方式）、failMode；`readScope` 预留不实现、凭据掩码默认关；**网络不纳入策略模型** | §10.7、§5.1、§4.5、§10.6；读策略与网络决定见 §1.0、§5.4 |
| Linux：默认极简写作用域 profile；显式 unshare、`--cap-drop ALL`、掩码手法、挂载排序；**seccomp + 两阶段 re-exec 降为可选加固** | §3.3、§5.5.4；收益/成本判断见 §6.2 |
| macOS：硬编码 `/usr/bin/sandbox-exec`、`-p` 内联 + `-D` 参数化、策略模板化、TIOCSTI 防护、嵌套 grant 重算、符号链接可写根拒绝、排除路径双拼写 | §3.2 |
| Windows：L1 从 AppContainer 调整为"受限令牌 + Job Object + 低完整性 + DACL"，AppContainer 降为 L2，新增 deny carveout 预 materialize；**确定性 `S-1-4` SID、restricting list 清单、default DACL 管道修复、自定义失败契约（不用 127）** | §2、§3.4、§5.3、§5.5.6、§9（行业收敛点） |
| 临时文件改为"匿名文件优先"（`O_TMPFILE` / memfd / 匿名句柄），并处理 argv 长度上限 | §4.7 做法二 |
| 新增"违规归因"（macOS `log stream` + 每命令 tag 对账） | §4.7 做法五 |
| 新增"凭据与秘密"：环境清理顺序 + 审计脱敏；掩码降为**默认关闭的 opt-in**（§1.0） | §4.5、§4.7 做法一/三 |
| 探测原则强化为"真跑最小等价命令，不看版本号"；不做环境识别（WSL / 容器等），一律靠探测 + 平台链 | §10.5 |
| 测试集新增持久化写入、容器 socket、终端注入、argv 超限用例 | §10.7、§5.1、§3.2、§4.7 |
| 新增项目形态：**SDK + CLI 双接入**（Go agent 进程内接入，其他 agent 走 JSON CLI），以及 QEMU + `selftest` 的跨平台验证方式 | 本项目需求（§1.6、§11、§13.1 C 组） |

## 1. 定位与边界

### 1.0 项目目的（决定取舍的前提）

runner 这个统一抽象的目的只有两件事：

1. **让 agent 更顺地执行**：shell 语义与用户习惯不变、失败可归因、被拒后有明确的"提权或停下"路径、提示预算极小（§1.5）。
2. **控制 agent 的影响范围**：把"能写哪里、能跑多久、进程树多大"变成**可声明、可强制、可观测**的策略。

**安全目标的边界（重要）**：我们要的是**程序意义上的安全** —— 不乱删、不乱改、不越界写、不做持久化注入、不通过等价 root 的功能通道逃逸、进程树不失控；**不追求个人信息的绝对保密** —— home 下的 `.env`、`.bashrc`、`~/.ssh` 等默认**可读，只是只读**。因此：

- 读侧限制不进 MVP：`readScope` 不实现、凭据掩码默认关、网络不隔离；
- 强制 deny 集只针对**写**与**功能通道**，且默认处置是只读（§5.3）；
- 需要保密的场景由用户显式开启掩码，属于可选项，不是默认行为。

由此推出定位：**这是"文件系统写作用域 + 进程树收敛 + 诚实标注"的边界，不是通用安全边界**（业界也有实现把自己明确定位为"文件系统作用域"而非通用安全边界）。因此：

- 不追求最强隔离：不隔离网络（§5.4）、读侧不设防、不上 VM；
- 不为"看起来更安全"牺牲执行体验：极简 profile 优先，加固后置；
- 凡做不到的必须自报（`enforcement: partial`），不谎报、不静默降级；
- 沙箱是**减害与兜底**，不是"允许危险动作"的依据 —— 危险动作仍由审批层按提示预算处理。

这条前提直接决定了后文的简化：Linux 默认用极简 profile、macOS 默认用"写作用域"profile、seccomp 与两阶段自举降为可选加固（§6.2、§6.3、§12）。

### 1.1 两层模型：审批 vs 沙箱

- **审批层**回答"这个动作该不该允许"（规则引擎、分类器、人工确认）—— **不在 runner 范围内**。runner 的义务是向审批层提供结构化事实：实际后端、实际级别、实际 shell、策略摘要、降级项、违规事件。
- **沙箱层**回答"就算允许执行，它能访问到什么"（OS 内核强制）—— **runner 的全部职责**。
- 前提结论（报告 §7.2、§10.9）：工具层限制不是安全边界，shell 本身就是图灵完备的替代路径（OpenCode 的 plan mode 被 `sed` 等价绕过）。因此 runner **不提供**"禁止某类命令"的伪边界，只提供真实边界；命令风险判定属于审批层。

### 1.2 包裹范围

- **沙箱内**：shell 进程及其派生的**全部后代**（fork/exec、管道、后台任务、子 shell）。
- **沙箱外**（由上层权限规则 gate）：内置文件/搜索工具、MCP 服务器、hooks、LSP、插件监视器。
- 可选扩展：`scope=process` 时把宿主进程整体放进同一边界（srt 模式）。此时必须追加**强制 deny 集**：`.git/hooks`、`.git/config`、shell 启动文件（`.bashrc`/`.zshrc`/`.profile` 等）、MCP 配置（`.mcp.json`）、`.mothx/` 目录 —— 写这些等于在下次启动时注入未沙箱代码（报告 §4.6、§10.7）。

### 1.3 范式选择

| 范式 | 采纳 | 理由 |
| --- | --- | --- |
| 包装式（argv wrapping） | **采纳** | 不替换用户 shell，只在外层套启动器；shell 语义、profile、用户习惯不变，隔离对用户透明（报告 §10.1） |
| 环境式（容器/VM） | 不采纳（接口预留） | 编排器持有 docker socket ≈ 主机 root、共享内核、启动成本高（报告 §6.4、§10.10）；后端可插拔，未来可接 microVM/远程执行 |
| 裸奔式（无强制隔离） | 不采纳 | git 回滚与 prompt 约束都不是执行边界（报告 §7.1、§7.2） |

### 1.4 目标与非目标

目标：

1. 一套策略描述，在各平台落地为**当前可用且稳定的写作用域边界**（不追求最强隔离，见 §1.0）。
2. 执行器统一进程生命周期：启动、stdio、超时、取消、进程树清理、资源限制、输出限流、退出码与信号语义。
3. 支持各系统经典 shell（macOS zsh/bash/sh、Linux bash/sh、BSD sh/csh/tcsh/ksh、Windows 以 PowerShell 为首选、busybox 与 cmd.exe 兜底），提供确定的兼容回退链与能力上报。
4. 降级诚实：`fail-closed` / `fail-open` 显式配置；任何未被强制的维度结构化上报。
5. 可自检（`doctor`）与可归因（违规事件回传）。
6. 提供 **SDK + CLI 两种接入方式**（§1.6）：Go agent 进程内接入，其他 agent 通过 JSON CLI 快速接入；两者共享同一套语义。

非目标：容器/VM 编排、内核虚拟化（Windows Sandbox 作为可选后端除外）、GUI 沙盒、权限提升、**命令审批与风险判定**（上层职责）、**其他语言的 SDK 绑定**（用 CLI 接入即可）。

可选托管：Linux 本地 exec-server v1 已实现（§8.2.1），SSH 按需启动与会话常驻已通过模拟传输验证（§8.2.4、§8.2.5），真实 SSH 验收待后续完成。只托管 SDK 的 Task/Job，不增加独立执行器、审批者或共享 Shell。服务端必须独立校验目标、工作区、请求归属及策略上限，默认连接结束时回收进程树；断线状态未知不重发、不切换主机或放宽隔离。开发验证工具 `hack/tasker` 不作为产品执行端点。首版不开放远程原生执行。

### 1.5 提示预算：审批必须稀缺

**结论：过多的审批选项等于没有审批。** 人的注意力是有限资源，每次弹窗都在消耗它；弹窗一多，用户就学会无脑确认，边界在事实上失效。

依据：

- 报告 §4.3：Claude Code 的沙箱默认是 **Auto-allow** —— 沙箱内命令自动批准、不弹窗，只有 deny 规则命中与极少数关键路径上的 ask 规则仍走人工流程。这正是"让 OS 边界承担绝大部分判断"。
- 报告 §7.2：OpenCode 的 allow/ask/deny 三态权限被 `sed` 等价绕过 —— 细粒度 ask 规则既累人又无效。

设计原则（可直接作为评审门槛）：

1. **沙箱内零提示**：凡是被 OS 边界兜住的动作，一律自动放行。沙箱的价值就是把"要问"变成"可以放心不问"。
2. **只在三类窄集合上问**，每类都必须可枚举、默认极少触发：
   - **越过或削弱边界**：沙箱外重试、提升后端级别、把可写根扩大到敏感路径；
   - **不可逆的外部副作用**（push 到远端、发布包、删远端分支）—— 属于审批层职责，runner 只提供事实；且应支持"会话/项目级一次决定"，不要每条命令问；
   - **命中强制 deny**：默认**不问，直接失败 + 归因**（§9）；只有用户显式要求"在沙箱外重试"时才问一次。
3. **可记忆**：同类决定在会话/项目内只问一次；提供模式级开关（如 yolo / agent / plan），不要做逐条规则的堆积。
4. **数量预算**：目标是"每会话平均提示次数 ≈ 0"。任何新增 ask 规则必须说明预期触发频率并默认关闭；评审时用"这条规则会让用户每天多点几次？"来否决。
5. **拒绝即事实，提权先审批**（被拒之后必须有明确出路，否则模型会自己找绕过办法）：
   - **只允许严格更宽的提权**：`strict → standard → none`；同级或更弱的请求直接返回、非严格更宽直接报错。这条在执行期校验，不写进工具 schema（避免模型把它当成可枚举的开关）；
   - **审批先于执行，且只对本次调用有效**（不因为一次提权就永久放宽）；
   - **用户拒绝即终态**：该命令停在 denied，并明确告诉模型"停下并解释，不要绕过"；
   - **成对约束硬校验**：提权请求必须同时带目标模式与一句非空理由，schema 表达不了的约束在执行期拦；
   - **统一的拒绝标记**（如 `[sandbox: denied under <mode> mode]`）：模型看到的词汇与"内核拒绝还是进程内 fence 拒绝"无关。字段名与流程接 mothx 现有审批服务，不引入第二套 schema。
   - **"申请权限"是一等能力，不是可选开关**：被拒 → 明确出路 → 审批 → 单次有效是正常路径（P1 落地），而不是让 agent 自己找绕过办法；Git 一次性授权也走同一条申请路径（§13.1 A2）。
6. **不新增命令黑名单式审批**：例如不引入"高风险网络命令清单"（`curl | sh`、`git push --force`、`npm publish` 等）—— 这类命令在开发中很常见，加了就是每天弹窗，久了必然被无脑确认；它们的真实风险由写作用域、强制 deny 集与审计共同承担（凭据掩码默认不开，§8.4）。

### 1.6 项目形态：SDK + CLI 双接入

核心是一套内部实现（policy / confine / exec / backend），对外提供**两个外壳**，语义完全一致：

| 接入 | 面向 | 形态 | 特点 |
| --- | --- | --- | --- |
| **SDK**（Go 库） | Go 写的 agent（mothx 自己） | 进程内调用 | 无序列化开销；任务上下文由调用方持有，可直接接 mothx 的会话 / 审批 / 事件存储；异步 job 由调用方的 JobManager 管理 |
| **CLI** | 其他语言 / 其他 agent | `mothx-runner exec / doctor / selftest` | 不要求实现 Go 绑定；请求与结果走 JSON；快速接入 |

- **两种外壳必须共享同一套语义**：同一个 PolicyIR、同一个 `ConfinedArgv` 接缝、同一个 `ExecResult`；CLI 只是把请求/结果序列化成 JSON，不允许有第二套逻辑。
- **差异只在任务上下文的归属**：
  - SDK：上下文由调用方持有（内存 + 调用方的会话存储）；
  - CLI：每次 `exec` 是一个新进程 ⇒ 上下文**必须落盘**（`<stateDir>/tasks/<taskID>/`，§5.5.1），用 `--task-id` 复用同一任务；这也是 §5.5 要求落盘的直接原因。
- **CLI 契约要点**：
  - `mothx-runner exec --request <file|->`：从文件或 stdin 读 ExecRequest（策略、命令、shell、limits、io、task-id），stdout 输出 ExecResult JSON；
  - 人类可读输出用 `--format text`；
  - **进程退出码不传命令退出码**：0 = runner 正常完成（命令退出码在结果里），runner 自身失败用专用码（建议 125，§6.5）—— 否则无法区分"命令失败"与"runner 失败"；
  - `doctor`：诊断输出（JSON + text）；`selftest`：跑逃逸用例集并输出报告 —— CI 在各平台虚拟机里调用它（§11）；
  - 结果里的 `stdout` / `stderr` 是 UTF-8 文本；非 UTF-8 输出走 `stdoutBase64` / `stderrBase64`（SDK 内部保留原始字节，CLI 负责可读性）；
  - 请求从 stdin 读（`--request -`），避免命令与策略出现在 `ps` 命令行里；
  - `limits` 是嵌套对象（`timeout` / `maxOutput` / `maxProcs` / `maxOpenFiles` / `maxFileSize` / `cpuTime` / `maxMemory`），时长用字符串（`"30s"`）；
  - 资源限制需要 helper 二进制：`--helper <path>`，缺省在 `PATH` 里找 `mothx-runner`；找不到时命令照常执行，并上报 `resource-limits-unavailable` 降级；
  - 提权申请通过请求里的 `escalation`（`mode` + `justification` + `approved`）表达：CLI 的调用方就是审批层，由它给出决定；提权必须带 `--task-id`，否则拒绝记录无处落盘。

## 2. 现状与问题（mothx 基线）

现状来自 mothx 主仓的 `internal/sandbox`、`internal/platform`、`internal/tools/bash.go`。

| 现状 | 问题 |
| --- | --- |
| Linux 用 bubblewrap（`bwrap.go`，含能力位探测与真实 profile 探针），macOS 用 `sandbox-exec`（`mac.go`，临时 profile 文件） | 两个后端各自返回 `*exec.Cmd`；进程组、清理、超时散落在 `tools` 层；后端之间没有统一能力声明；profile 走命名临时文件，存在 wrap→exec 之间的替换窗口 |
| BSD 走 `platform_other.go` → `NoneSandbox` | BSD 完全没有隔离，即使 OpenBSD unveil/pledge、FreeBSD jail/capsicum 可用 |
| Windows `winSandbox.IsAvailable()` 恒为 false，明确拒绝"只裁剪环境变量"充当沙盒 | 方向正确（不谎报安全边界），但缺少真正可用的后端（受限令牌 + Job Object + 低完整性 + DACL） |
| Shell 选择集中在 `platform.DefaultShell()` + `ShellArgs()`，按文件名 switch | 无能力探测；`$SHELL` 白名单漏掉 csh/tcsh；方言差异（csh 重定向、cmd 的 `%VAR%` 与 `^`、PowerShell 引号）未建模 |
| Windows 候选链是 内嵌 busybox → powershell.exe | 无 cmd.exe 兜底；busybox 与 PowerShell 的语义差异未在结果中体现 |
| 降级信息只有 `Manager.FallbackError()` 一个 error | 无法回答"哪些维度没被强制"，无法审计，也无法支撑 fail-closed 决策 |
| 进程清理：Unix `Setsid` + `kill(-pgid)`；Windows 只 `Process.Kill()` | Windows 杀不掉孙进程；没有统一的"软杀 → 宽限 → 硬杀"语义 |
| 沙箱接口是 `WrapCommand(ctx, shell, cmd, opts) *exec.Cmd` | 沙箱与执行耦合，无法在 Windows 统一挂 Job Object，也无法在 fork/exec 之间施加限制 |
| 无持久化保护集、无容器 socket 保护集 | Agent 可写 `.git/hooks`、shell 启动文件、MCP 配置实现"下次启动注入"；可通过 docker socket 近似拿到主机 root |
| 无违规归因 | 命令被拒时只能看到非零退出码，用户与模型都无法知道"被哪条规则挡住" |

**结论**：需要把"策略 → 后端 → 进程"拆成明确分层，补齐 Windows 与 BSD 后端、统一 Shell 层、结构化降级报告、持久化保护集与违规归因。

## 3. 业界对齐：调研结论 → 本方案取舍

| 调研结论 | 取舍 | 落点（本文章节） |
| --- | --- | --- |
| 策略即数据、执行无感知；两层之间不出现 shell 字符串 | 采纳 | §4.2、§8.5（策略以 JSON/结构化数据传给 helper，不用命令行片段） |
| argv 包装而非替换 shell | 采纳 | §4.1 |
| spawn 层与策略层解耦 | 采纳 | §4.1、§4.2 |
| 子进程继承是沙箱成立的前提 | 采纳 | §6 各后端、§8.1（Windows 禁止 Job breakaway） |
| deny default + 显式枚举 | 采纳 | §5、§6 |
| 受限读从"空文件系统"起步，而不是只读根再打补丁 | **不采纳**（MVP 不做读限制，字段预留；读默认全开且只读） | §1.0、§6.2 |
| 能力探测靠真跑，不靠版本号 | 采纳 | §6.2、§7.4、§9 |
| fail-open / fail-closed 必须显式配置，无人值守强制 closed | 采纳 | §5.2 |
| 持久化攻击面需要独立保护 | 采纳（强制 deny 集） | §5、§6 |
| 网络隔离的终点是代理而非黑名单 | **不采纳（当前阶段不做网络隔离）**：不实现 `off`、不做 allowlist 与代理；重新评估的触发条件见 §5.4 | §5.4、§13 |
| 凭据保护（env 清理、文件掩码、sentinel、per-credential host） | 部分采纳：环境清理 + 审计脱敏；掩码是**默认关闭的 opt-in**；不做 MITM 代理与 sentinel 替换 | §1.0、§8.4、§13 |
| 违规检测用系统日志流 + 每命令 tag 对账 | 采纳（macOS 必做，Linux/BSD 尽力） | §9 |
| 安全层不应依赖被判定对象（tree-sitter 而非真实 shell） | 采纳为原则 | §7.7 |
| 虚拟命令翻译（`__read`/`__write` → 沙箱内原语） | 列为可选特性 | §7.6 |
| `O_TMPFILE` 匿名参数文件 | 采纳 | §8.5 |
| bundled bwrap 兜底 | 待定（离线价值高，但增加分发体积与供应链面） | §13 |
| 容器/VM 派 | 不采纳（作为可插拔后端预留） | §1.3、§13 |
| 沙箱接缝可整体替换（报告 §5.5.1） | 采纳，但**契约是我们自己的**：字段按本项目需要定义，不沿用任何一家的 schema | §4.1、§4.2、§8.6 |
| `enforcement` 自报 full/partial（报告 §5.5.4、§5.5.6） | 采纳为硬契约：partial 必须列缺口，且不允许因此静默降级 | §4.2、§8.6 |
| 平台链 + 单候选不探测（报告 §5.5.3） | **部分采纳**：多候选才探测（一次、缓存）；单候选把"不可用"推迟到执行期 fail-closed，`doctor` 不受此约束 | §4.2、§6.1、§9.2 |
| 模式状态存会话事件、log-only（报告 §5.5.2） | 采纳（mothx 已有会话与事件存储，落地成本低） | §5、§14 |
| 提权编排（报告 §5.5.7） | 采纳**原则**（拒绝即终态、审批先于执行、单次有效、告知模型不要绕过）；字段与流程接 mothx 现有审批服务 | §1.5 |
| 极简 profile vs 重型加固（报告 §3.3 vs §5.5.4） | 默认极简、加固可选 —— 理由是本项目目标与 Go 实现约束，不是"别人这么做" | §6.2、§6.3、§12 |
| macOS 写作用域 vs `deny default`（报告 §5.5.5 vs §3.2） | 默认写作用域，`deny default` 作为可选 profile；代价（读不设防）明确承认 | §6.3 |
| Windows 受限令牌细节（报告 §5.5.6） | 采纳**平台事实**（SID 行为、管道 pass-2、完整性级别），标注需我方 CI 复验；失败契约自定义（**不用 127**） | §6.5 |
| Shell 候选链纯函数 / `lstat`（报告 §5.5.8） | 采纳（可测性要求 + 平台事实），探测异常即 false | §7.2 |

### 3.1 与各家的关键差异（我们不照抄的地方）

调研报告里的四家各有其上下文（云端 / 企业 / CLI 插件化）。本方案的组合与它们都不同，差异是刻意选择：

| 维度 | 各家做法 | 本方案 | 为什么不同 |
| --- | --- | --- | --- |
| 边界定位 | 有的追求"尽量强"（seccomp、代理、凭据哨兵）；有的自称"文件系统作用域" | 明确写作用域 + 进程树收敛 + 诚实标注 | 目标是**让 agent 顺 + 控影响范围**，不是最强隔离（§1.0） |
| 网络 | 全部默认拒绝 + 代理 / 域名白名单 | **不隔离** | 本地开发禁网会被天天绕过，反而更不安全（§5.4） |
| 审批与提示 | auto-allow / 提权编排 / Require-Prefer 各一套 | 沙箱内零提示 + 三类窄集合 + 拒绝即终态 | 提示预算是硬约束；不引入命令黑名单（§1.5） |
| Linux 加固 | 两阶段 + 条件化 seccomp / 无 seccomp / 手写 BPF 三种 | 默认极简，可选加固 | Go 线程语义 + helper 分发风险 vs 边际收益（§6.2） |
| macOS profile | `deny default` 全白名单 / 写作用域两种 | 默认写作用域 | 维护成本与定位；代价是读不设防（§6.3） |
| Windows | 专用账号 + 防火墙 + Job + session launcher / C# helper / 纯 FFI 令牌（无 Job） | 同用户受限令牌 + DACL + 低完整性 + **Job Object**，per-command 起步 | 要进程树收敛；不要专用账号与防火墙这类重运维（§6.5） |
| 状态延续 | 报告未覆盖（多为 per-command、无延续） | 任务级上下文（scratch/cache/cwd/env/deny 刷新） | 多次起 shell 是常态，延续性是执行顺畅的前提（§5.5） |
| 模式命名 | 三档命名各家不同 | 沿用 mothx 的 `strict / standard / none` | 不引入第二套词汇，映射只在文档说明（§5） |
| 失败契约 | 有实现用 exit 127 表示 runner 失败 | 自定义退出码 + 结构化 `runnerFailureRules` | 127 在 shell 语义里是"command not found"，会误导（§6.5） |

## 4. 总体架构

### 4.1 分层与数据流

```
调用方（mothx tools / CLI / SDK / 其他宿主）
   │  ExecRequest{ Command | Argv, Shell?, Policy, Limits, IO, Scope, FailMode }
   ▼
[1. API 层]        参数校验、请求归一化、同步/异步分流
   ▼
[2. Policy 层]     路径规范化、冲突检测、强制 deny 集合并 → PolicyIR
   ▼
[3. 协商层]        平台链 → 单候选不探测、多候选探测一次并缓存
                   → 选定后端 / 降级（记录）/ 全不可用则 fail-closed
   ▼
[4. Shell 层]      候选链、可用性校验、方言能力、参数构造
   ▼
[5. 接缝层]        confine(argv, policy) → ConfinedArgv：
                   argv（改写后）+ enforcement(full|partial) +
                   denialSignatures + runnerFailureRules +
                   limits + 匿名文件 + 清理钩子 + 降级 + 归因 tag
   ▼
[6. 平台后端]      只负责"怎么施加限制"（可整体替换，shell 执行器零感知）：
                   linux-bwrap / linux-landlock / darwin-seatbelt /
                   openbsd-unveil / freebsd-jail|capsicum /
                   windows-token / none（+ 可选加固：seccomp、两阶段自举）
   ▼
[7. 执行器]        启动（对沙箱无感知）、进程树、IO 泵与限流、超时、取消、收割
   ▼
ExecResult{ ExitCode, Signal/Termination, Stdout, Stderr, Truncated, Duration,
            Backend, Mode/Level, Enforcement, Shell, ShellProfile,
            Degradations[], Violations[], Cleanup }
```

### 4.2 关键设计决定

1. **策略即数据**。策略序列化为 JSON 传给 helper 或 shim，**绝不**把策略拼成命令行片段或 shell 字符串（业界通行做法，报告 §3.3）。OS 机制负责强制，两层之间只有结构化接口。
2. **argv 包装 + spawn 层无感知**。后端只产出"改写后的 argv"（`[launcher, launcherArgs..., --, shell, shellArgs...]`），执行器照常启动。唯一例外是 Windows：受限令牌/AppContainer 需要扩展的 `CreateProcess`（`STARTUPINFOEX` / session launcher），用统一 `Launcher` 接口封装，其余平台仍走 argv。
3. **加固后置，默认极简**。默认只用极简 profile（bwrap 写作用域 / Seatbelt 写作用域 / 受限令牌），先把"控制影响范围"做对做稳；**两阶段自举 + seccomp 属于可选加固（P4）**，不进 MVP。理由：与 §1.0 的目的（执行顺畅优先）一致；不做网络隔离后 seccomp 的边际收益进一步下降，而实现风险（Go 线程语义、helper 分发）不小；极简 profile 已经能拿到写作用域 + pid ns + die-with-parent 这三项主体能力。
4. **匿名文件优先**。profile / bwrap 参数 / 脚本内容走 `O_TMPFILE`、memfd 或 Windows 匿名句柄，通过 `/proc/<pid>/fd/<n>` 或 `--args` 传递；任何时刻都不出现可被替换的命名路径。命名临时文件仅作为兜底，且必须 `O_EXCL` + `0600` + 随机名 + 退出清理。同时处理 argv 长度上限（`MAX_ARG_STRLEN` = 32 页）：超限时把参数落到匿名文件而不是硬塞 argv。
5. **fail-open / fail-closed 显式化**。`FailMode` 取 `require` / `prefer` / `none`（业界普遍提供这类显式开关，报告 §3.4、§4.4）。无人值守场景（serve、CI、消息渠道）强制 `require`；GuardFall 的实测警告是"沙箱 opt-out 开关是最常见的实际失效路径"，所以降级必须在上层可见，不能只写日志。
6. **强制 deny 集不可关闭**。持久化文件与容器 socket 两类路径由 runner 内置强制 deny，调用方只能扩展、不能删减（详见 §5.3）。
7. **探测靠真跑**。后端与 shell 的可用性一律用"最小等价命令实跑一次"判定，不解析版本号、不依赖 `--help` 输出（bwrap 的 `--help` 能过但真实 profile 被拒是已知坑）。
8. **违规归因**。每条命令分配随机 tag，采集内核 deny 事件（macOS `log stream`、Linux 可选 seccomp audit / bwrap 失败输出、BSD 与 Windows 对应机制）并按进程树对账（内核日志不含 tag，实测），结果里回答"被哪条规则挡住"。
9. **接缝返回"怎么启动 + 怎么判断失败"**。后端不返回进程，而是 `ConfinedArgv`：`argv` + `enforcement` + `denialSignatures`（内核拒绝的 stderr 方言）+ `runnerFailureRules`（启动器自身失败的判定规则）。理由：mothx 的工具层、审批层、UI 都要回答"这是被边界挡住还是命令自己失败"，平台方言不能泄漏到上层；且我们要能不改 shell 执行器就替换后端（BSD / Windows / 未来的远程执行）。字段按本项目需要定义，不沿用任何一家的 schema。
10. **`enforcement` 必须自报**。后端要么 `full`，要么 `partial` 并列出缺口（landlock 老 ABI、Windows 硬链接别名与读不设防等）。**不允许把 partial 说成 full**，也不允许因为 partial 就静默降级到无沙箱 —— 缺口是事实，交给上层与用户判断。
11. **平台链 + 探测克制**。按平台定候选链；**多候选才做功能性探测**（每个候选一次、结果缓存），单候选不探测 —— 探测本身有副作用（真实跑一次 profile）且单候选没有仲裁对象，把"不可用"推迟到执行期 fail-closed 即可；`doctor` 不受此约束，它本来就要给出完整诊断。
12. **可写根单一真源**。沙箱 profile 与进程内 fs fence 共用同一个 `writableRoots()` 纯函数，避免两个执行面给出不一致的边界（这是工程要求，与谁做过无关）。

### 4.3 三种作用域

| scope | 包裹对象 | 优点 | 代价 |
| --- | --- | --- | --- |
| `command`（默认） | 单条命令的 shell 及其后代 | 边界清晰、失败可重试、与现有工具语义一致 | 每条命令有启动开销；文件工具/MCP 在边界外 |
| `session` **（已实现，SDK-only）** | 任务内长驻的 POSIX shell | 启动成本摊薄；cwd / export 跨命令延续 | deny 集在会话开始时固定（自报 gap）；输出不流式；异步/提权不支持；Windows 与 CLI 不可用 |
| `process` **（已实现，launcher）** | 经 runner 启动的长驻进程树 | 进程树整体处于同一边界，适合 agent 主进程 | 不包裹 runner 自身或边界外的文件工具/MCP；强制 deny 集照常生效 |

三种作用域现已实现；`ConfinedArgv` 接缝与后端接口保持不变。

**延续性正交于作用域**：即使每条命令单独包装，也需要任务级上下文来保证文件、缓存、cwd、env、后台 job 在命令之间延续（§5.5）。`session` 作用域解决的是"shell 进程本身长驻"，不是"状态延续"的必要条件。

## 5. 策略模型（PolicyIR v2）

| 维度 | 字段 | 说明 |
| --- | --- | --- |
| 作用域 | `scope` | `command`（默认）/ `session`（SDK-only 持久 POSIX shell）/ `process`（launcher 作用域）；三者都实现，进入任务策略身份 |
| 文件系统 | `workspaceRoots[]` | **工作区根，1..N 个**；模式统一决定读写（`standard` 可写 / `strict` 只读）；沙箱内保持宿主原路径，不重映射，见 §5.1 |
| | `readScope` | **MVP 不实现**（字段预留）：读默认全开且只读，见 §1.0 |
| | `extraWritable[]` | 与工作区无关的显式可写授权（任务 scratch、工具缓存等），不受模式影响 |
| | `deny[]` | 调用方显式拒绝（优先级高于 allow） |
| | `persistenceDeny[]` | **内置强制**，见 §5.3 |
| | `containerDeny[]` | **内置强制**，见 §5.3 |
| | `protectGit` | `.git` 保护与一次性授权钩子（授权走提权申请路径，§13.1 A2） |
| 网络 | — | **当前阶段不做网络隔离**：策略模型不设该字段，后端不施加任何网络限制；结果固定标注 `network: not-isolated`，见 §5.4 |
| 环境 | `envMode` | `clean`（默认）/ `allowlist` / `inherit` |
| | `envAllow[]` `envDeny[]` `envSet{}` | 白名单、黑名单、覆盖值 |
| | `credentialMask[]` | 可选、**默认关**：路径级完全掩码（读/写都拒绝），复用 `mask` 处置；可作用于工作区根之外，见 §8.4 |
| | `credentialMaskEnv[]` | 可选、**默认关**：在环境构建后删除指定变量，覆盖 `inherit` 与请求 overlay |
| 进程 | `execAllow[]` | 允许 exec 的路径前缀（macOS/BSD 强相关） |
| | `maxProcs` | 进程数上限（fork 炸弹防护） |
| 资源 | `wallTimeout` `cpuTime` `maxMem` `maxFileSize` `maxOpenFiles` `maxOutput` | 各平台映射见 §8.3 |
| IO | `stdin` | `none`（默认）/ `text` / `file` |
| | `pty` | 是否分配伪终端（默认 false） |
| 模式 | `mode` | 沿用 mothx 的 `strict` / `standard` / `none`（不引入第二套词汇）。与业界常见三档的对应仅作说明：`strict ≈ read-only`、`standard ≈ workspace-write`、`none ≈ danger-full-access`；`none` 是**显式不设防**，不是"更宽的沙箱" |
| profile | `profile` | `write-scope`（默认）/ `deny-default`（opt-in 高安全 profile，仅 macOS Seatbelt；不可用时 fail-closed）。属于任务策略身份 |
| 虚拟命令 | `virtualCommands` | opt-in（默认 false）：启用 SDK/CLI 的结构化读写在沙箱内执行；仅 POSIX / `scope=command`，属于任务策略身份 |
| 失败语义 | `failMode` | `require` / `prefer` / `none` |
| 归因 | `attribution` | 是否采集违规事件（默认开，失败不影响执行） |
| 任务延续 | `taskScratch` | 任务级持久临时目录（沙箱内 `/tmp` 的宿主落点），见 §5.5 |
| | `cacheDirs[]` | 需要跨命令保留的缓存目录（默认任务级；宿主级需显式配置） |
| | `taskCwd` | 任务级工作目录（runner 拥有；命令内 `cd` 不跨命令） |
| | `taskEnv{}` | 任务级环境变量覆盖（命令内 `export` 不跨命令） |
| | `denyRefresh` | 每条命令开始时重新解析治理文件集合（默认开） |

- **异步提权**（实现期补齐）：`StartEscalated(ctx, grant, req)` 与同步版共享同一套校验与单次消费；授权在启动时消耗，任务模式不变。
- **模式状态存会话日志**：切换模式不改配置文件，而是往会话日志追加一条 `sandbox/mode` 事件，重启靠重放恢复；该事件 **log-only，不进模型上下文**（见 §14）。
- **有命令在跑时拒绝删除任务**（实现期修复）：`Close(true)` / `DeleteTask` 在 `active > 0` 时返回 `ErrBusy`，避免把 scratch 从运行中的命令脚下删掉（unlink 后目录仍可写但数据会丢失）。任务结束（`job.Wait()`）后自动放行。
- **残留任务的清理是显式的**（实现期）：`SweepTasks(olderThan)` / `doctor --sweep 72h`。不做自动清扫 —— 长时间运行的命令不会更新任务状态文件，仅凭 mtime 无法区分"空闲"和"忙"，而在进程内 `active > 0` 时清扫会直接返回 `ErrBusy`。
- **任务策略是身份的一部分**（实现期修复）：用已存在的 task id 搭配不同策略会报 `ErrTaskPolicyMismatch`，而不是静默替换边界；需要换策略时显式删除任务（SDK `DeleteTask`，CLI `--reset`）。模式与工作目录仍可通过 `SetMode` / `SetCwd` 显式变更。
- **可写根单一真源**：`writableRoots(policy)` 是纯函数，沙箱 profile 与进程内 fence 共用（§4.2 第 12 条）。

### 5.1 路径规范化

- 相对路径按**第一个工作区根**（`workspaceRoots[0]`）展开；`Abs` + `Clean`；能解析符号链接的用 `EvalSymlinks`，不存在的路径解析到"最长已存在祖先 + 后缀"。
- 拒绝"deny 路径包含任一工作区根"；拒绝 deny 与任何可写授权互相包含/重叠。
- **符号链接可写根默认拒绝**：可写根的路径组件里出现符号链接时报错并给出可操作提示，只对受信任目录提供显式 opt-out。理由是符号链接会把"可写范围"悄悄指到策略之外，且可在两次命令之间被切换（配合上面的双拼写与 TOCTOU 条目）。
- **排除路径保留双拼写**：同时记录"逻辑路径"与"解析后物理路径"，防止 symlink 在两次命令之间被切换而绕过（报告 §3.2）。
- **嵌套可写根的 union 语义**：多个可写根互相嵌套时，要重新计算每个 grant 的排除子路径，保证内层限制不被外层 grant 覆盖；同时保护只读路径的祖先目录，防止通过重命名可写目录把后代移出边界。
- **多工作区根**（`workspaceRoots[]`，1..N 个）：
  - 所有根地位平等，模式统一决定读写；沙箱内**保持宿主原路径，不做重映射**（agent 看到的路径与宿主一致，避免路径心智负担）；
  - 根之间允许嵌套（monorepo + 子包），嵌套时按上一条的 union 语义处理；
  - `taskCwd` 必须落在某个根或 `extraWritable[]` 内，否则请求被拒绝，并在错误里列出当前可写根 —— 帮 agent 自我修正，不走审批（§1.5）；
  - 根被删除或重命名：每条命令开始时重新解析（与 deny 刷新同批，§5.5.2）；Windows 上重命名会派生新 SID、旧 ACE 惰性（§6.5）。
- Windows 额外：大小写不敏感比较、UNC 与长路径（`\\?\`）、8.3 短名、reparse point。
- macOS 额外：大小写不敏感的 APFS 默认卷、`/var` → `/private/var`、`/tmp` → `/private/tmp`。
- **TOCTOU**：规范化与执行之间存在竞态。后端应在挂载/ACL 层使用规范化后的路径；能走匿名文件/已打开 fd 的地方就不要走命名路径；测试必须覆盖符号链接替换场景。

### 5.2 协商规则（fail-open / fail-closed）

| FailMode | 后端可强制所需维度 | 动作 |
| --- | --- | --- |
| `require` | 是 | 使用 |
| `require` | 否 | **拒绝执行**，返回缺失的能力清单（不降级、不静默） |
| `prefer` | 否 | 降级到下一级后端，记录 `Degradation{code, dimension, reason, severity}` |
| `none` | — | 直接使用 `none` 后端，但仍上报"哪些维度没有边界" |

- 降级信息必须投影到上层可见位置（工具结果、UI、审计），不能只写日志。
- 无人值守入口（serve / CI / 消息渠道）默认 `require`。
- 文件系统 helper 类操作（需要越过沙箱边界的宿主侧动作）在无沙箱时一律报错，不参与降级。

### 5.3 强制 deny 集

每个条目都带**处置方式**，默认是**只读**（读允许、写禁止），只有功能通道才用更重的手段：

| 类别 | 条目 | 处置 | 为什么 |
| --- | --- | --- | --- |
| 持久化面 | `.git/hooks`、`.git/config`（含 worktree 对应文件） | `read-only` | 写这些等于下次启动注入未沙箱代码；读不影响安全（`.git/config` 若被 mask，git 读不到 `user.name`，commit 会直接失败） |
| 持久化面 | shell 启动文件：`~/.bashrc`、`~/.zshrc`、`~/.profile`、`~/.bash_profile`、`/etc/profile.d/*` | `read-only` | 同上；home 下这些文件**默认可读、只是只读**（§1.0） |
| 持久化面 | Agent/MCP 配置：`.mcp.json`、`.mothx/`、`.claude/`、`.codex/`、`.agents/` | `read-only` | 同上 |
| 功能通道 | `/var/run/docker.sock`、`/run/podman/podman.sock`、`~/.docker/run`、`~/.colima`、`~/.orbstack`、`~/.rd` | `mask`（完全不可访问） | 这不是个人信息问题：能连上 docker socket ≈ 主机 root，是必须封死的功能通道 |
| 功能通道 | 容器二进制与守护进程：`docker`、`dockerd`、`podman`、`colima`、`nerdctl` | `deny-exec` | 同上 |
| 功能通道（macOS） | `com.docker.*` 等 mach 服务 | `deny` | 同上 |

- 凭据文件（`.env`、`~/.ssh`、`~/.aws/credentials`、`~/.npmrc` 等）**不在强制集里**：默认只读、不掩码；需要保密时用 `credentialMask[]` 显式开启（§8.4）。
- **deny 扫描会剪枝依赖/构建目录**（实现期优化）：`node_modules`、`vendor`、`.venv`、`target`、`dist`、`build`、`.cache` 等不下降扫描。它们很大、不会承载项目的 `.git`/`.mcp.json`，走进去只会烧掉扫描预算。代价是**剪枝目录内的嵌套仓库不被覆盖**，这一点写在代码注释与文档里而不是隐藏；扫描上限同时从 5000 提到 20000。基准（2000 文件 + 3 个嵌套仓库）：约 3.6ms/次；含 node_modules（100 包 × 50 文件）从 6.1ms 降到 0.29ms/次。
- **符号链接的治理路径**（实现期修复）：`.git`、`.mcp.json`、根级 shell 启动文件如果是符号链接，只有当解析后的目标仍在同一个根内时才保护它（保护目标路径本身）；指向根外的符号链接本来也不可写，不跟随、不保护。
- **已定（A1）：强制集只保留两类** —— **可写根内部的治理文件**（`.git/hooks`、`.git/config`、`.mcp.json`、`.mothx/`、项目内的 shell 启动文件）与**功能通道**（容器 socket / 二进制）。home 下的 shell 启动文件、容器 socket 平时本来就在可写范围之外（写作用域已挡住），因此**仅当用户把 home / socket 目录显式加入可写集时才生成对应条目**，平时不产生任何 profile 开销。
- 这两类集合**内置且不可被调用方关闭**，只能扩展；`process` / `session` 作用域下必须全部生效。已知语义差异：Linux 下 deny 列表在启动时一次性构建，会话中新建的嵌套仓库不在覆盖内（报告 §11）—— 本方案按 §5.5.2 每条命令重新解析。

**各后端如何落地这三种处置**：

| 处置 | bwrap | Seatbelt | Windows 令牌 | OpenBSD unveil |
| --- | --- | --- | --- | --- |
| `read-only` | 在根的 `--bind` 之后追加 `--ro-bind <path> <path>` | `(deny file-write* (subpath …))`，追加在 allow 之后 | deny write ACE | `unveil(path, "r")` |
| `mask` | 绑定 `/dev/null` 或空 tmpfs 覆盖 | `(deny file-read* file-write* (literal/subpath …))` | deny 全部 ACE | 不 unveil（连带读也没了） |
| `deny-exec` | **不支持**（需 seccomp，属可选加固）→ 记为该后端的 `partial` 缺口 | `(deny process-exec (literal …))` | deny execute ACE | 不 unveil（同样连带读） |

- bwrap 的 `deny-exec` 缺口：容器二进制在只读系统路径里，执行它本身无害，风险在于它能连 socket（已被 `mask` 挡住）；因此**接受这个缺口并自报 partial**，不为它把 seccomp 拉进 MVP。
- OpenBSD unveil 是白名单语义，没有"只禁执行、允许读"的表达；这两类处置在 unveil 下会连带影响读，P3 设计时要确认可接受的替代（例如用 pledge 能力集限制）。

### 5.4 网络：当前阶段不做隔离

**决定：不做网络隔离。** 不实现 `net=off`、不做域名 allowlist、不做本机代理；策略模型不设网络字段，各后端不施加任何网络限制。结果固定标注 `network: not-isolated`，让调用方与用户清楚沙箱**不覆盖**这一维。

理由：

- 开发工作流几乎全部依赖网络：包管理器（npm / go / pip / cargo）、`git push` 与拉取、容器镜像、LLM 与云 API、本地 dev server 与端口探测。禁网会让沙箱变成"每天都要绕过的东西"。
- **强制禁网会反过来降低安全性**：GuardFall 的实测结论是"沙箱 opt-out 开关是最常见的实际失效路径"。一个天天被绕过的强边界，不如一个天天生效的弱边界。
- 主机级沙箱本来就不隔离同身份的其他进程、也不隔离内核；网络只是其中一维。
- 与提示预算一致（§1.5）：为网络隔离引入的审批、代理与例外配置，最终都会变成每天弹窗或每天绕过。
- 与安全目标一致（§1.0）：数据外泄不在本项目要解决的问题里，为它增加默认成本（掩码、审批、隔离）不划算。

**需要说清楚的边界**（不要在文档或 UI 里把沙箱说成防外泄的边界）：

1. 读默认全开：home 下的 `.env`、`~/.ssh`、`~/.aws/credentials` 等**可读**（只读）。
2. 供应链 / 远程代码不受限：`curl | sh`、投毒依赖、下载可执行文件后执行，沙箱都不拦。
3. 远端副作用不受限：往 git remote 推送、调用云 API 产生费用或破坏性变更，沙箱都不拦（属审批层职责）。

因此定位要写清楚：**本沙箱是"限制写入范围 + 防误操作 + 收敛进程树"的边界，不是防数据外泄的边界。**

**配套**：

| 项 | 决定 |
| --- | --- |
| 凭据 | 默认**不掩码**（只读即可）；需要保密时显式开启 `credentialMask[]`（§8.4） |
| 审计 | 命令与策略审计（§9.2），作为**事后**发现手段 |
| 审批 | 不新增网络命令审批清单（§1.5）；不可逆的外部副作用由审批层按会话/项目级一次决定处理 |
| 标注 | 结果固定携带 `network: not-isolated`，UI 与工具描述不得暗示沙箱覆盖网络 |

**重新评估的触发条件**（满足任一再立项，不提前做）：

- 出现无人值守且高敏感的入口（serve / CI / 消息渠道处理不可信输入）；
- 需要处理不可信仓库或外部 PR；
- 用户明确提出保密要求（开启掩码也覆盖不到）；
- 审计发现实际的外泄事件。

届时再决定实现形态（完全 `off` 还是域名 allowlist + 代理），并同步评估它对提示预算与日常绕过率的影响。

### 5.5 任务级延续性：多次起 shell 时的状态与文件

**问题**：一个任务里会多次起 shell。包装式沙箱是"每条命令一个实例"，如果不额外设计，下面这些东西会在命令之间丢失或漂移：沙箱内 `/tmp`、缓存目录、工作目录、环境变量、后台进程、治理文件（deny carveout）、模式与 ACL 状态。

**原则**：**延续性由"任务上下文"承载，不由 shell 进程承载。** runner 维护一个任务级对象，每条命令复用它；shell 本身每次新起（默认不保留长驻 shell 进程）。

#### 5.5.1 任务上下文（TaskSandboxContext）

| 字段 | 作用 | 生命周期 |
| --- | --- | --- |
| `taskID` / `sessionID` | 标识 | 任务开始创建 |
| `scratchDir` | 沙箱内 `/tmp`（及 `TMPDIR`/`TEMP`/`TMP`）的宿主落点，跨命令持久 | 任务结束清理（失败时保留供排查） |
| `cacheDirs[]` | 需要跨命令保留的缓存（默认任务级；可选挂宿主缓存目录） | 任务级默认清理；宿主级需显式配置 |
| `cwd` | 任务级工作目录（runner 拥有，不依赖 shell 的 `cd`） | 跨命令持久 |
| `env` | 任务级环境变量覆盖（`export` 不跨命令） | 跨命令持久 |
| `mode` + 模式历史 | 当前模式与切换记录（会话事件，log-only） | 跨命令持久 |
| `denySet` | 治理文件集合（`.git/hooks` 等）**每条命令开始重新解析** | 每命令刷新 |
| `materialized` | 已预创建的 deny carveout / 已传播的 ACE | 跨命令复用（O(1) skip） |

存储：内存 + 落盘到任务目录（重启可恢复）；模式切换写会话事件（§5、§14）。

#### 5.5.2 文件延续性

- **工作区文件**：天然延续（写的是宿主 FS）。这也是"控制影响范围"与"延续性"的交汇点：读写范围由策略决定，但已写入的内容不会被后续命令回滚。
- **沙箱内 `/tmp`**：默认做成**任务级持久**（bwrap 用 `--bind <scratchDir> /tmp`，而不是每命令 `--tmpfs /tmp`）。否则编译器/包管理器的中间产物、脚本临时文件每条命令都丢，agent 会被反复卡住。
- **沙箱内的 `/tmp` 就是 scratch 挂载点**（实现期实测）：宿主 `/tmp` 下未显式绑定的路径在沙箱内不可见，写入落在 scratch 里。因此"写根目录之上"这类用例的工作区不能放在 `/tmp` 下（selftest 会自动改用 `/var/tmp` 之类的基目录）。
- **缓存目录**：`~/.npm`、`~/.cache/go-build`、`~/.cargo` 等若不可写，每条命令都要重新下载/重建 —— 这是"执行不顺"的最大来源之一。默认给**任务级缓存目录**并注入相应环境变量；用户可显式选择挂宿主缓存（更快，但要接受跨任务投毒，见 §5.5.5）。
- **治理文件**：deny carveout 在任务开始 materialize，但任务中途新建的嵌套仓库/`.git` 不在覆盖内（报告 §11 的已知语义）→ **每条命令开始时重新解析 deny 集**（按 glob 找治理文件，限制扫描深度与数量），不要只在任务开始算一次。
- **模式切换不回滚**：`strict` 之后切到 `standard`，之前写下的文件仍在。只读模式下 restricting list 不带写 SID、历史 ACE 天然惰性（Windows 访问检查的性质，需复验）—— 因此规则是：**降级不撤销，升级要 materialize**。

#### 5.5.3 Shell 状态延续性

| 状态 | 是否延续 | 说明 |
| --- | --- | --- |
| 工作目录 | **延续（runner 拥有）** | 命令里的 `cd` 不跨命令；需要延续时由调用方显式更新任务 cwd |
| 环境变量 | **部分延续** | 任务级 env 覆盖延续；命令内 `export` 不延续（工具描述要写明） |
| shell 函数 / 别名 / history | 不延续 | 每次新起 shell |
| 后台进程 | **延续（按 job）** | 异步 job 的沙箱实例存活到 job 结束或显式 kill；不能因为前台命令返回就杀掉它（`--die-with-parent` 之类语义要对齐到 job 生命周期） |
| 守护进程 / socket 等进程间状态 | 不延续（除非 `scope=session`） | 需要跨命令存活的走异步 job 或 `session` 作用域 |

#### 5.5.4 为什么不默认用持久 shell

- 持久 shell 必须长驻在沙箱内（`scope=session`），等于用"每条命令可重试、边界清晰"换"状态累积、不可复现"；
- 状态延续用任务上下文（scratch / cache / cwd / env）已经覆盖绝大多数需求；
- 提示注入留在 shell 里的状态会跨命令存活，扩大影响面；
- 真需要持久 shell 的场景（REPL、dev server、交互式工具）用 `scope=session` 或异步 job 显式开启。

#### 5.5.5 延续性带来的信任面（必须承认）

- 任务内共享 scratch/cache ⇒ **信任是任务级的**：前一条命令投毒（改缓存、放同名可执行文件）会影响后一条命令。这是延续性的固有代价，靠"任务级隔离 + 任务结束清理"控制范围。
- 跨任务共享宿主缓存 ⇒ 投毒可跨任务存活，**默认不共享**，需显式配置。
- 并发命令共享 scratch 会竞争（锁文件、缓存写入）→ 并发时给每条命令独立子目录（`$TMPDIR` 指向 `<scratch>/cmd-<id>`），任务级共享目录留给串行使用。

#### 5.5.6 各后端如何落地

| 后端 | 持久 scratch | 缓存目录 | 备注 |
| --- | --- | --- | --- |
| bwrap | `--bind <scratchDir> /tmp`（替代每命令 `--tmpfs /tmp`） | 逐个 `--bind` | 路径稳定 ⇒ 命令间可见 |
| landlock | 把 scratch/cache 加进 `readWrite` allow-list | 同上 | 不做虚拟化，天然延续 |
| Seatbelt | `(allow file-write* (subpath <scratchDir>))` | 同上 | 无虚拟化，宿主 `/tmp` 本来就延续 |
| Windows token | 确定性 `tempWriteSid(scratchDir)` + ACE 一次传播 | 同上 | 路径不变 ⇒ SID 不变 ⇒ 后续命令 O(1) skip |
| OpenBSD unveil | `unveil(scratchDir, "rw")` | 同上 | unveil 是白名单，必须显式列出 |
| FreeBSD jail | nullfs 挂载或 jail 内固定路径 | 同上 | 需预配置 |

## 6. 沙箱后端矩阵（v2）

### 6.1 降级阶梯总表

| 平台 | L1 | L2 | L3 | 兜底 |
| --- | --- | --- | --- | --- |
| Linux | bwrap 极简写作用域 profile（`--ro-bind / /` + 可写根 `--bind` + pid ns + die-with-parent） | landlock（无 userns 环境；写作用域，deny carve-out 不支持 → `partial`） | 可选加固：seccomp + 两阶段自举（P4） | none |
| macOS | `sandbox-exec` 写作用域 profile（`allow default` + `deny file-write*` + 可写根放行） | 可选高安全 profile（`deny default` 全白名单） | — | none |
| OpenBSD | unveil + pledge（shim） | — | — | none |
| FreeBSD | jail（root/预配置，vnet 可禁网） | capsicum 受限 helper | chroot + setuid（root） | none |
| NetBSD / DragonFly | 暂无轻量机制（预留 jail/kauth） | — | — | none |
| Windows | write-restricted token（确定性 `S-1-4` SID）+ 低完整性 + DACL + **Job Object** | AppContainer + Job Object | Windows Sandbox / 容器（需 Hyper-V） | none（Job + 环境裁剪，非安全边界） |

原则不变：**只有明确标注为安全边界的层级才能满足 `prefer`/`require`**；兜底永远只能算 `none`。BSD 侧注意：调研报告未覆盖任何 BSD 产品，**业界无先例**，属于自研，验证成本与风险都更高（见 §12、§13）。

### 6.2 Linux

**默认：极简写作用域 profile**

MVP 只求"写作用域 + 进程树收敛"：`--ro-bind / /`、`--dev /dev`、`--unshare-pid`、`--proc /proc`、`--die-with-parent`；可写模式对**每个工作区根**逐个 `--bind <root> <root>`（多根并列、路径原样；`/tmp` 走任务级 scratch，见 §5.5）。策略以结构化数据传给 helper 或直接生成 argv，不拼命令行片段。

为什么默认这么薄：

- 我们的目标是控制**写入范围**与进程树，不是防 syscall 攻击面（§1.0）；
- profile 越短越能逐行审计，失败面小，CI 可稳定复现；
- 真正的加固（seccomp）依赖 helper 与线程语义，风险与收益不对等（见下）。

下面的 bwrap 参数要点与掩码手法同样适用于默认 profile。

**可选加固（P4）：两阶段自举 + seccomp**

```
runner
 └─ helper --policy <JSON> -- <shell> <args...>
      ├─ 阶段一：exec bwrap <mount/namespace args> -- helper --inner-stage ...
      └─ 阶段二（已在沙箱视图内）：
           ├─ 断言 effective/permitted capability 集合为空（否则立即失败）
           ├─ 安装 seccomp filter + 按需 PR_SET_NO_NEW_PRIVS
           └─ exec <shell> <args...>
```

为什么必须两段：seccomp 必须在文件系统视图建立之后、真实命令 exec 之前装入；"cap-drop ALL 是否真的生效"用硬校验而不是信任参数。

**为什么默认不做 seccomp**：

- 收益侧：我们不隔离网络、读侧不设防，seccomp 能额外挡住的"越界"很有限（主要是内核攻击面与逃逸向量）；
- 成本侧：`PR_SET_SECCOMP` 是线程级，Go 宿主必须靠 shim 单线程早期施加或 `TSYNC`；还要额外分发与签名 helper；
- 结论：列为可选加固（P4），不进 MVP。业界既有把 seccomp 做进默认链的（报告 §3.3），也有完全不做的（报告 §5.5.4）—— 两种都存在说明它不是必选项，我们按自己的收益/成本判断。

**bwrap 参数要点**

- `--new-session`、`--die-with-parent`（父进程退出即杀整棵进程树）、`--chdir`。
- **显式 `--unshare-user`**：不依赖 bwrap 自动行为（uid 0 时自动行为会被跳过），同时阻止通过宿主 procfs 的 root/cwd/fd 链接做 ptrace 探测。
- `--unshare-pid`、`--unshare-ipc`、`--unshare-uts`；**不加 `--unshare-net`**（当前阶段不做网络隔离，见 §5.4）。
- `--cap-drop ALL`。
- 文件系统（读默认全开，见 §1.0）：`--ro-bind / /` + `--dev /dev`，可写根用 `--bind` 叠加；**可写根内部的强制 deny 条目要在其后用 `--ro-bind` 覆盖**（§5.3，顺序错了等于没限制）。
  - `readScope=allowlist`（空文件系统起步）**MVP 不实现**，字段预留。
- deny 处置手法（§5.3）：`read-only` 用 `--ro-bind` 覆盖（必须排在可写根 bind 之后）；`mask` 用 tmpfs remount-ro 或绑定 `/dev/null`（仅功能通道用，如容器 socket）；**挂载点按目标路径长度排序**，保证父目录先于子目录绑定。
- `--tmpfs` 带大小上限（沿用现有 `tmpSize` 归一化）。
- **strict 模式必须显式 `--ro-bind <root> <root>`**（实现期发现）：scratch 绑定在 `/tmp` 上，会把宿主 `/tmp` 整个遮住；如果工作区根恰好在 `/tmp` 下，strict 模式（根不参与可写绑定）就看不见它，`--chdir` 直接失败。标准模式因为根已 `--bind`，同一个问题不出现。

**seccomp 规则（仅在启用可选加固时生效；精确建模，不做一刀切黑名单）**

- **网络相关 syscall 不拦截**：`socket` / `socketpair` / `connect` 等一律放行（当前阶段不做网络隔离，见 §5.4）。报告里"只放行 `AF_UNIX`、其余返回 `EPERM`"的条件化规则属于网络隔离方案，此处**不采用** —— 否则会意外掐掉命令的网络能力。
- **x32 ABI 旁路**：架构检查挡不住 x32 调用者，必须把带 `X32_SYSCALL_BIT (0x40000000)` 的号一并注册。
- `io_uring`（setup/enter/register）无条件封死：常见的内核攻击面与沙箱逃逸向量。报告给出的理由是它可绕过 `socket()` 直接创建 AF_VSOCK；在不做网络隔离的前提下该理由弱化，但"封死 io_uring"本身仍值得保留。
- `request_key` 封死：能召唤宿主 helper 绕过沙箱发起请求（纵深防御；网络维度本身不隔离）。
- 其他：`ptrace`、`mount`、`perf_event_open`、`keyctl` 等按攻击面逐条建模，每条规则注释写清攻击路径。
- **Go 实现注意**：`PR_SET_SECCOMP` 是线程级。业界有实现只在当前线程装 filter（因为它 fork 后立即 exec），Go 宿主不能照搬，必须在 shim 的单线程早期阶段施加，或使用 `SECCOMP_FILTER_FLAG_TSYNC` 同步到所有线程。
- `PR_SET_NO_NEW_PRIVS` **按需启用**：setuid 版 bwrap 依赖特权，只在需要 seccomp/landlock 时才设置，避免破坏 setuid 部署。

**探测与环境特例**

- 探测：先用真实 profile 跑一次最小等价命令（读 `/proc/self/status`、写 tmp），不靠 `--help` 或版本号。
- bwrap 老版本不支持 `--argv0` → 走兼容路径；bwrap 缺失 → 是否随分发内置 bundled bwrap 见 §13。
- **不做环境识别**（WSL、容器、gVisor、受限 AppArmor 等）：一律走"真实 profile 探测 + 平台链回退"，探测失败就 fail-closed 并给出可操作原因。WSL2 本质就是 Linux，走同一条 Linux 路径，没有特殊分支。
- 已知缺口（如实标注，不做特殊拦截）：在 WSL2 上，通过 interop 启动的 Windows 进程不在 Linux 沙箱边界内，写作用域对它们无效。
- **uid 0 场景**：Linux 5.12+ 把 uid 0 映射进 user namespace 需要 `CAP_SETFCAP`，缺失时每条沙箱命令都会在写 uid map 时失败 → 探测并给出可操作报错（不要让用户只看到 "Operation not permitted"）。

**L2 landlock + seccomp**

- landlock（5.13+）不需要 root 与 user namespace，适合 bwrap 不可用时回退（已实现，经 shim 施加）。
- **已知限制（实现期确认）**：同一 layer 内规则取**并集**，因此无法在可写根内部挖出只读路径 —— 治理文件（`.git/hooks`、`.git/config`）与容器 socket 的 `mask` 都表达不了。landlock 只提供写作用域：可写根内可写、其余一律拒写；读与执行不受限。因此只要强制 deny 集非空，landlock 就自报 `partial` 并列出 `deny-entries` 缺口。
- **需要 shim helper**：landlock 是自我限制，必须在目标进程 exec 前施加（`no_new_privs` + `landlock_restrict_self`），所以走 `mothx-runner shim`；helper 缺失时该后端不可用（多候选链探测失败会降级，单候选链在执行期 fail-closed）。
- 探测：用 shim 在临时目录上真实施加一次 landlock 并执行 `echo ok`，而不是只查内核版本。

**可选增强**：cgroups v2 做内存/pids 限制（需 systemd 委派或 root），不可用时只记降级。

### 6.3 macOS

- **启动器路径硬编码** `/usr/bin/sandbox-exec`，防止 PATH 注入。
- 最终 argv：`/usr/bin/sandbox-exec -p <完整 SBPL> -D<参数名>=<路径> ... -- <shell> <shell 参数...>`。`-p` 内联策略（避免命名临时文件的替换窗口），`-D` 把路径参数化（避免路径转义问题）。
- **策略模板编译进二进制**，生成器是"数据 → 结构化策略"的纯函数，不做任何 shell 字符串拼接；模板与生成逻辑分离，便于审计。
- **默认 profile：写作用域**：`(version 1)` + `(allow default)` + `(deny file-write*)` + 对**每个工作区根**逐个 `(allow file-write* (subpath ...))`（外加 `/dev/null` 字面量放行）；多根嵌套时按 union 语义重算排除子路径。
  - 为什么不用 `deny default`：`deny default` 要长期维护 sysctl / mach / TLS / PTY / 各类运行时兼容项的白名单，任何遗漏都会变成"命令莫名其妙失败"，与"让 agent 顺"直接冲突；而我们要控制的只是**写入范围**。
  - 可写根必须来自与进程内 fence 共用的 `writableRoots()` 纯函数（§4.2 第 12 条），两个执行面不可能给出不一致的边界。
  - 依赖"SBPL 后序规则优先"：`deny file-write*` 在前、可写根 allow 在后。
  - 代价（明确承认）：**读不设防、`process-exec` 不限制、网络不限制** —— 必须在结果里如实体现（`enforcement` 与 `network: not-isolated`），不能因为 profile 简单就把它当成完整边界。
- **可选高安全 profile 已实现**（`profile: deny-default`，默认仍是 `write-scope`）。白名单是我们自己的最小集合，逐项实测，不照抄任何现成清单：
  - `(deny default)` 起步，显式放行：`file-read*`、`process-exec`、`process-fork`、`signal (target same-sandbox)`、`process-info*`、`sysctl-read`、`mach-lookup`、`network*`、`file-ioctl`、`ipc-posix*`、`system-socket`。
  - 放行之后追加窄拒绝：`(deny mach-lookup (global-name-prefix "com.docker."))`、`(deny file-ioctl (ioctl-command TIOCSTI))`；写作用域与 deny 条目规则与默认 profile 相同。
  - 读、网络、`process-exec` 仍是显式放行而不是限制：这与 §1.0 的契约一致，不把它们谎报成"被隔离"。
  - **setuid 二进制不可执行**：内核报 `forbidden-exec-sugid`，SBPL 没有对应放行操作；`/bin/ps` 等 setuid 工具在 deny-default 下会失败。这是该 opt-in profile 的有意取舍，写进结果与文档。
  - 该 profile 只由 Seatbelt 声明 `Caps.DenyDefault`；其它平台/后端收到显式请求时 fail-closed，不回退到写作用域或 none。
  - macOS 工具的 per-user 临时目录来自 `confstr(_CS_DARWIN_USER_TEMP_DIR)` 而非 `$TMPDIR`；它作为派生可写基础设施加入 `CacheDirs`，否则 `mktemp` / `xcrun` / git 在两种 profile 下都会被拒。
- 文件策略：
  - 写授权是 union 语义，嵌套可写根要重算排除子路径；保护只读路径的祖先目录，防重命名移出边界。
  - **符号链接可写根默认拒绝**，只对受信任目录提供显式 opt-out，报错信息要写清配置位置与信任范围。
  - 排除路径同时保留逻辑路径与解析后物理路径。
  - 依赖"SBPL 后序规则优先"的求值语义：deny 规则必须追加在 allow 之后。
- 网络：profile **不包含任何网络限制**（不加 `deny network*`），见 §5.4。
- 容器逃逸面：`/var/run/docker.sock`、`~/.docker/run`、`~/.colima`、`~/.orbstack`、`~/.rd` 全部 deny；容器二进制 `deny process-exec`；`com.docker.*` mach 服务拒绝。
- 违规归因：`log stream` + root shell pid 的进程树对账（内核日志不含 profile tag，见 §9.1）。
- 风险：Apple 已将 `sandbox-exec` 标记为 deprecated；探针失败即降级并给出明确原因，生成器与策略层解耦以便将来迁移。
- `enforcement` 自报 `partial` 并列 gap `hardlink-alias`：可写根内指向根外文件的硬链接按路径获得写授权，会修改根外同一个 inode；Seatbelt 无法按 inode 限制，因此报缺口而不是谎报 `full`（同一缺口在 Windows 也已实测确认）。

### 6.4 BSD

**OpenBSD（已实现并通过 QEMU 实测）**
- `unveil(2)` 表达路径表：基础 `/` 给 `rx`（读与执行），可写根给 `rwxc`；`read-only` 用 `rx`、`mask` 用空权限、`deny-exec` 用 `r`。**实测（7.9）更具体的后序规则既可以加权限也可以减权限**（例如 `rwxc` 根内的 `""` 子路径写入被拒），所以不需要拒绝 allow/deny 重叠。
- `pledge(2)` 在 shim 中完成，顺序是逐条 unveil → `unveil(NULL, NULL)` → pledge → exec；promise 必须包含 `inet`（当前不做网络隔离，见 §5.4）。
- Go shim 自身额外使用 `error` promise，让 runtime 线程未列出的 syscall 返回 ENOSYS 而不是杀进程；`execpromises` 把真实 promise 交给目标命令。
- 后端通过 `mothx-runner shim` 施加，helper 缺失即 fail-closed；自报 `partial` + `hardlink-alias` gap。

**FreeBSD（`freebsd-jail`，root-only，写作用域已实现并实测）**
- **jail**：需要 root；后端为每条命令创建一个 jail root，用**逐层 carve** 的 nullfs 挂载避免“父 nullfs 内再挂子 nullfs”的 `Resource deadlock avoided`：可写根的祖先目录递归、其兄弟路径只读挂载，可写根最后 rw 挂载；`/dev` 用 devfs、`/proc` 用 procfs，符号链接复制原 target。
- **jail root 本身是一个 tmpfs**：先 rw 挂 tmpfs 并创建全部 mount target/符号链接，再 `mount -u -o ro` 冻结，最后才挂子挂载。否则 carve 祖先目录是宿主 jail root 里的普通目录，jail 内 root 可写入（实测会逃出写作用域）。
- 命令以 `jexec <jail> <argv>` 启动，结束后 `jail -r`、逆序 `umount -f`、卸载 tmpfs 并删除 jail root。非 root 或工具缺失时探针失败，按 fail mode 回退。
- **deny 处置**：可写根内/外的 read-only 在同一路径自挂 `nullfs -o ro`（保留读、拒绝写）；deny-exec 自挂 `nullfs -o ro,noexec`；mask 目录用 tmpfs 覆盖，内容隐藏但目录可读（gap `mask-directory-empty-view`），mask 文件 fail-closed 并提示改用目录。Caps 为 `DenyEntries/DenyExec=true`。
- **capsicum**：`cap_enter()` 后只能通过已打开 fd 访问资源，对任意 shell 不友好，未实现。
- **chroot + setuid**：需 root，不隔离网络与进程，未实现。

**NetBSD / DragonFly（均已实测）**：暂无与 unveil/pledge 等价的轻量机制，先落 `none` + 明确降级上报，接口预留。NetBSD 10.2 arm64 guest 与 DragonFly 6.4.2 x86_64（Linux 宿主 KVM）均实测 `doctor` 只有 none、`selftest` 11/0/13、`failMode=require` 返回 125 拒绝执行；DragonFly 默认 shell 为 csh，selftest 已按其方言生成截断用例。

**BSD 通用兜底**：rlimit + 环境裁剪 + 独立进程组 + 工作目录校验。**不是安全边界**，结果必须标记 `degraded: fs`（网络不隔离是既定事实，不进降级列表）。

### 6.5 Windows

**L1 受限令牌 + Job Object + 低完整性 + DACL**（业界收敛方向，见报告 §9；下面按本项目约束取舍）

- `CreateRestrictedToken`：去掉特权、组 SID 设为 deny-only、完整性级别降到 Low/Untrusted。
- Job Object：`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`、进程数、内存、CPU 速率，**禁止 breakaway**（否则子进程可逃出 Job）；`CREATE_NEW_PROCESS_GROUP` 用于控制台信号。
- DACL：为可写根授权，deny 集用 deny ACE。**deny carveout 预 materialize**：沙箱启动前由主机侧预创建治理文件（如 `.git/hooks`），避免"文件不存在所以无法 deny"的空档。
- 网络：不隔离；WFP / 防火墙规则**不纳入当前范围**（见 §5.4）。
- 包裹范围：Codex Windows 是 session launcher（整个 session 进沙箱），本方案 MVP 用 per-command，接口支持 session。
- 失败语义：沙箱不可用直接报错（fail-closed），不做静默降级。
- **用确定性 SID，不用随机 SID + 状态文件**：对 `realpath` 规范化后的工作区路径做 SHA-256，派生自定义授权机构（authority 4）下的 `S-1-4-x-y`；任务级 scratch 用独立的固定子授权机构。我们的理由：任务内路径稳定（§5.5）⇒ SID 稳定 ⇒ ACE 一次传播后后续命令可 O(1) 跳过；崩溃后没有状态文件要恢复；大小写/别名拼写收敛到同一 SID。已知副作用：重命名目录会派生新 SID，旧 ACE 成为惰性残留。
- **多工作区根 = 多个写 SID**：每个根派生自己的确定性 SID 并各传播一次 ACE；`standard` 模式至少要有一个写 SID（没有就报错，而不是退化成"哪里都能写"）；根越多，首次 ACE 传播成本线性增长，后续命令仍是 O(1) skip。
- **restricting list 按模式精确裁剪**（平台事实，**需我方 CI 逐项复验**）：`logon SID` + `Everyone` 预计必须保留（进程初始化 / DLL 加载 / CNG 的保活组，缺一个 pwsh 可能直接崩）；`Authenticated Users` 剔除（封 C 盘根 `AU:(AD)` 树创建逃逸，代价是 WMI CIM 不可用）；`INTERACTIVE` / `LOCAL` 剔除（封 Public 目录可写授权）。只读模式下 restricting list 不带写 SID，历史遗留 ACE 天然惰性、降级无需撤销 —— 这一点对"模式切换不回滚"（§5.5.2）很关键。
- **default DACL 必须合并 restricting SID 的全控制 ACE**（平台事实，需复验）：受限令牌原样继承用户 default DACL，其中没有 restricting SID，子进程 stdio 匿名管道创建可能直接 `ERROR_ACCESS_DENIED`（spawn EPERM）。注意：新对象自带 DACL 能过 pass-2，但能否创建仍由父容器 DACL 决定 —— 边界没有被放宽。
- **强制降到 Low 完整性**（`S-1-16-4096`），否则强制标签不生效。
- **`enforcement: partial` 必须自报已知缺口**：NTFS 硬链接可把授权文件别名到工作区外、读操作不受限、被其他 AppContainer 用 package SID 加过 ACL 的树低完整性子进程读不了。三条都要在结果与 UI 里可见（§14）。
- **失败契约自定义**：runner 任何一步失败都**不启动子进程**，输出带固定前缀的结构化错误（如 `mothx-runner/sandbox: <detail>`），并使用**专用退出码**（建议 125，避开 126/127 这两个 shell 语义码）；原始 NTSTATUS / errno 放进结构化字段，不做截断重映射。这条规则作为 `runnerFailureRules` 数据返回（§4.2 第 9 条）。
- **与业界方案的差异**：有实现走专用账号 + 防火墙 + 私有桌面 + session launcher（重运维）；也有实现用纯 FFI 令牌但**没有 Job Object**（进程树不收敛）。我们取中间：同用户受限令牌 + DACL + 低完整性 + **Job Object**，per-command 起步，不引入专用账号与防火墙。

**实现落地（v2.20）**

- 后端 `windows-token` 产出结构化 `shim.WindowsSpec`（写根 + 确定性 SID、read-only/mask/deny-exec 路径、Job 上限、完整性档位），由 `mothx-runner shim -- <target>` 执行：helper 用普通令牌改 ACL、创建 write-restricted token、合并 default DACL，再以 `CREATE_SUSPENDED | CREATE_NEW_PROCESS_GROUP` 调 `CreateProcessAsUser`，分配 Job 后 `ResumeThread`。策略始终是 JSON 数据，不拼命令行。
- restricting list 为 `logon SID + Everyone + 写 SID`；`Authenticated Users` / `INTERACTIVE` / `LOCAL` 不进入 restricting list，从而封住 C 盘根 `AU:(AD)` 与 Public 目录的写授权。
- 默认**不降完整性**（保持 medium）：Low 令牌会因强制标签拒绝写入既有 medium 工作区文件，而给工作区降标签需要 `SeSecurityPrivilege`。写作用域由 write-restricted SID + DACL 承担；`integrity-not-low` 与硬链接别名、读不设防、AppContainer ACL 树的兼容性一起写入 `EnforcementGaps`，结果始终是 `partial`。
- deny carveout：`.git/hooks` 与 `.mothx` 缺失时由主机侧预创建目录；其余缺失文件不虚构，记为 `deny-carveout-absent`。
- 已知实现限制：ACE 首次传播按树遍历（`maxACLEntries` 有上限，超限 fail-closed）；runner 若已处于不允许嵌套的 Job Object，Job 分配会失败并 fail-closed；这些都需要 Windows CI 实测后收紧。

**L2 AppContainer + Job Object**
- 更强的边界：独立 SID、对象访问受 ACL 约束。但 AppContainer **默认无网络能力**，与"当前阶段不隔离网络"的要求冲突（需要额外授予 `INTERNET_CLIENT`）—— 这是它不适合作为默认后端的又一个理由。
- 代价：目录授权需要给容器 SID 加 ACL（**修改宿主目录 ACL 的副作用**，必须可回滚并在结果中报告），兼容性坑更多。定位为"可选的更强后端"，不作为默认 L1。

**L3 Windows Sandbox / 容器**：需 Hyper-V 与额外功能，重量级、启动慢，仅在显式配置时启用。

**兜底**：Job Object + 环境裁剪 + 工作目录校验，**不是安全边界**（与 mothx 现状判断一致），绝不能满足 `prefer`/`require`。

**Windows 特有坑**
- 没有 fork/exec 语义，一切走 `CreateProcess`（`STARTUPINFOEX` + `PROC_THREAD_ATTRIBUTE_*`）；参数拼接规则与 Unix 完全不同。
- `TEMP`/`%TMP%` 可能被劫持：临时文件用 `GetTempFileName` + `CREATE_NEW` + 独占句柄，能用匿名句柄就不要落盘。
- 控制台代码页（GBK/UTF-8）导致输出乱码，需要探测并转换。
- 取消语义：`CTRL_BREAK_EVENT` → 宽限 → `TerminateJobObject`。

## 7. Shell 层

### 7.1 候选链（经典 shell 优先）

| 平台 | 1 | 2 | 3 | 4 |
| --- | --- | --- | --- | --- |
| macOS | 显式指定 | `$SHELL`（校验通过） | `/bin/zsh` | `/bin/bash` → `/bin/sh` |
| Linux | 显式指定 | `$SHELL`（校验通过） | `/bin/bash` | `/bin/sh`（可能是 dash/ash/busybox） |
| FreeBSD / OpenBSD / NetBSD / DragonFly | 显式指定 | `$SHELL`（校验通过） | `/bin/sh` | `/bin/csh` 或 `/bin/tcsh`（BSD 传统）→ `/bin/ksh` |
| Windows | 显式指定 | `pwsh.exe`（7）→ `powershell.exe`（5.1 兜底） | 内嵌 busybox `sh`（POSIX 兼容） | `cmd.exe`（最后兜底） |

- "经典 shell"指各系统默认/传统的交互 shell：macOS 是 zsh，Linux 是 bash，BSD 是 sh（历史交互默认是 csh/tcsh），Windows 是 cmd.exe。
- **Windows 以 PowerShell 为首选**（功能最全、错误与退出码可控），busybox 提供 POSIX 语法，cmd.exe 只作最后兜底。**不做方言检测、也不做方言改写**：链是固定的，调用方需要 POSIX 宿主时显式标记 `requirePOSIX`（此时 busybox 提前到首位）。
- 候选顺序可被配置覆盖，但**显式指定的 shell 不可用时必须报错**，不允许悄悄替换。
- 沙箱不改变 shell：包装式范式下，shell 及其 profile、别名、用户习惯保持不变（报告 §10.1）。**例外**：PowerShell 走 `-NoProfile`（见 §7.3.1），这是有意的取舍。

### 7.2 可用性校验

1. 绝对路径优先；`PATH` 查找仅用于 Windows 的 `cmd.exe` / `powershell.exe` 这类系统自带程序。
2. 必须是普通文件、可执行位（Windows 看扩展名与 ACL）、非目录。
3. Unix 上可选要求出现在 `/etc/shells`（或 `getent shells`）；`$SHELL` 只在已知 shell 家族内接受（现有白名单需补 csh/tcsh/ksh93/ash/busybox）。
4. **真跑探针**：不解析版本号，直接执行一条最小等价命令（如 `printf ok` / `Write-Output ok`），确认能启动、能回读退出码（报告 §10.5）。
5. **候选链是输入的纯函数**：已知路径 → `PATH`（含 Store 执行别名）→ 版本兜底（如 `System32\WindowsPowerShell\v1.0\powershell.exe`），不读版本号做门禁。纯函数是为了可单测（无平台依赖）。
6. **探测用 `lstat` 而不是 `stat`**（平台事实，需我方验证）：Store 版执行别名是 reparse point，`stat` 跟随目标可能撞上 ACL 报 `EACCES`。
7. **任何探测异常都返回 false**：不允许"探测失败就当作可用" —— 探测失败时的安全答案是不可用。
8. 校验失败记录原因，供 `doctor` 输出。

### 7.3 参数构造与方言差异

| shell | 参数 | 关键差异 |
| --- | --- | --- |
| sh / bash / zsh / ksh / ash / busybox sh | `-c <cmd>` | POSIX 语法；`2>&1`、`&&`、`$(...)`、here-doc |
| csh / tcsh | `-c <cmd>` | 变量用 `set`/`$var`，重定向 `>&`，无 `2>&1` 惯用法，部分 POSIX 特性缺失 |
| rc（plan9） | `-c <cmd>` | 语法完全不同，仅在 plan9 出现 |
| cmd.exe | `/d /s /c "<cmd>"` | `%VAR%`、`^` 转义、命令连接符 `&` / `&&` / `\|\|`、不支持单引号；多行与特殊字符建议写入匿名 `.cmd` 再 `/c` |
| PowerShell / pwsh | `-NoProfile -NonInteractive -Command <cmd>`（需要执行脚本文件时才加 `-ExecutionPolicy Bypass` + `-File`）；含引号/换行/非 ASCII 时改用 `-EncodedCommand`（UTF-16LE + Base64） | 变量 `$env:X`、反引号转义；**退出码要显式 `exit $LASTEXITCODE`**；错误流与 `$ErrorActionPreference`；详见 §7.3.1 |

要点：
- **不做方言改写**。把 bash 语法"翻译"成 sh 或 PowerShell 不可靠；runner 只负责选对 shell、构造正确参数、如实上报用了哪个 shell。
- argv 入口优先于 shell 字符串：能不用 shell 就不用，规避全部方言问题。
- Windows 上把命令交给 `cmd` 时，注意 Go 的参数引号规则与 cmd 的二次解析；跨一层就要多测一层。

### 7.3.1 PowerShell 专项（Windows 首选宿主）

PowerShell 是 Windows 上的首选宿主，下面几条是实现时必须处理的（候选链与探测参考报告 §5.5.8，判定方式参考报告 §10.11）：

- **候选链是纯函数，不做版本门禁**：`%ProgramFiles%\PowerShell\7\pwsh.exe` → `PATH`（含 Store 执行别名）→ `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe`（5.1 兜底）。不读版本号。
- **探测用 `lstat`、异常即 false**：Store 版执行别名是 reparse point，`stat` 跟随目标可能撞 ACL 报 `EACCES`；探测失败一律当作不可用。
- **真跑探针**：`Write-Output ok` 之类最小命令，确认能启动、能回读退出码。
- **判定不依赖真实 PowerShell**：任何"命令特征"提取（是否触及受保护路径、是否含 `.git` 访问）都用独立解析/正则，**不得**用 `pwsh -Command` 求值得到（§7.7）。
- **`-NoProfile` 是有意的取舍**：沙箱内不加载用户 profile（profile 可能做危险事，也可能依赖外部状态）。
  - **不影响环境变量的读取**：`$env:PATH`、`$env:PSModulePath` 仍来自进程继承的环境（由 runner 构造，§8.4），`-NoProfile` 不改变这一点。
  - **影响的是内容**：用户在 profile 里对 `PATH` / `PSModulePath` 的增补（scoop、conda、shims 之类）在沙箱内**不生效**。需要时用任务级 `taskEnv` 显式补 PATH，或让 agent 用绝对路径；工具描述要写明。
  - 相邻但不同的坑：PATH 完全由 runner 传入的环境决定（`CreateProcess` 继承父进程环境，不重读注册表），所以 runner 自己的环境陈旧（如以服务方式运行）会直接反映到沙箱内 —— 那是 runner 的环境问题，不是 `-NoProfile` 的问题。
- **退出码必须显式**：`$LASTEXITCODE` 只是原生程序的退出码；不 `exit` 时 PowerShell 自己可能返回 0/1。统一用 `-EncodedCommand` 包一层 `& { <cmd> }` + `exit $LASTEXITCODE`，保证结果契约里的退出码可信（**需实测确认**）。
- **错误流**：原生程序 stderr 会进 error stream；`$ErrorActionPreference` 会改变 cmdlet 行为；是否 `2>&1` 由调用方决定，runner 不改写。
- **输出编码**：`[Console]::OutputEncoding` 与 code page 都会影响结果，按 §8.2 统一探测与归一化。
- **执行策略**：`-Command` 传字符串不受 ExecutionPolicy 限制；只有落临时 `.ps1` 走 `-File` 时才需要 `-ExecutionPolicy Bypass`。
- **沙箱侧无特殊处理**：PowerShell 及其子进程（conhost、原生命令）都在受限令牌 + Job Object 内（§6.5、§8.1）。

### 7.4 能力探测（ShellProfile）

| 维度 | 含义 |
| --- | --- |
| `posix` | 是否 POSIX 语法（sh/bash/zsh/ksh/ash） |
| `stderrRedirect` / `hereDoc` / `pipe` / `glob` / `jobControl` | 常用特性 |
| `chain` | `;` / `&&` / `\|\|` 支持情况 |
| `envSyntax` | `$VAR` / `%VAR%` / `$env:VAR` |
| `exitCode` | 退出码语义（cmd 的 `errorlevel`、PowerShell 的 `$LASTEXITCODE` 与 `exit`） |
| `utf8` / `crlf` | 输出编码与换行 |
| `builtins` | 是否有 `which` / `echo -n` 等（busybox applet 集） |

来源：**静态表**（按 shell 家族）+ **一次性运行时探针**（缓存、离线可跑）。用途：
- 调用方声明"需要 POSIX 语法"时，不满足就按链回退或直接报错；
- 结果里回填 `shell` 与 `shellProfile`，上层（工具描述 / prompt）据此调整措辞；
- `doctor` 输出各候选 shell 的能力矩阵。

### 7.5 兼容回退规则

1. 显式指定 → 不可用即报错（附原因）。
2. 隐式默认 → 按 §7.1 顺序取第一个通过校验者。
3. 能力不满足 → 若请求标记 `requirePOSIX`，回退到链上满足者；否则继续执行并记 warning。
4. Windows 按 §7.1 的链回退（PowerShell → busybox → cmd）；**各宿主之间不做命令改写**，只换宿主并在结果里标注。调用方标记 `requirePOSIX` 时 busybox 提前。
5. 启动失败（launch error）时允许在链上重试下一个候选；命令已启动后失败**不**重试（避免重复副作用）。
6. 任何回退都写入 `Degradations[]`，包含"原本想用哪个、为什么换、换成了谁"。

### 7.6 虚拟命令翻译（已实现）

内部文件操作可以翻译成沙箱内原语，让文件读写也落在同一边界内。本项目的实现是 opt-in 的：

- 策略字段 `virtualCommands`（默认 false）开启后，SDK 提供 `Task.VirtualRead(path)` / `Task.VirtualWrite(path, data)`；CLI 通过 `virtual` 对象使用同一 SDK 逻辑，并要求 `--task-id`。
- 翻译是固定脚本 `/bin/sh -c '/bin/cat "$1" > "$2"'`，路径只作为 argv 位置参数传入，**不做 shell 插值**；读的 stdout 与写的输入都落在任务 scratch 文件，避免管道截断与二进制损坏。
- 虚拟读：读默认全开，但 `mask` / `credentialMask` 仍然拒绝；虚拟写：完整遵守写作用域、deny 集、profile（含 deny-default）与凭据掩码。失败时返回正常的 `Result`（`exitCode` / `denied` / 归因），不抛成 runner 错误。
- 边界：仅 POSIX 与 `scope=command`；Windows、session、`RunOnce` 显式拒绝；单次读上限 64MiB。它仍然走同一条 `ConfinedArgv` / 执行器路径，没有引入第三条执行路径。
- CLI 结果以 `data`（UTF-8）或 `dataBase64`（非 UTF-8）返回读内容；文本格式在结果后追加 `--- data ---`。

### 7.7 命令判定不依赖目标 shell

Codex 用 tree-sitter（独立语法解析）而不是真实 PowerShell 做命令判定，理由是"安全层不应依赖被判定对象"（报告 §10.11）。runner 本身不做审批判定，但这条原则要写进契约：
- runner 提供的任何"命令特征"信息（如是否触及受保护路径、是否包含 `.git` 访问）必须用独立解析/正则实现，**不得**通过调用目标 shell 求值来获得。
- 现有 mothx 的 `GitAccessRequired` 是正则提示而非边界，定位正确；保持"提示 ≠ 强制"的分工，强制永远在 OS 层。

## 8. 执行器

### 8.1 进程模型与进程树

- **Unix**：`setsid`（或 `setpgid`）建立独立进程组；取消/超时先 `SIGTERM` 整个组，宽限期后 `SIGKILL` 整个组；配合 `PR_SET_PDEATHSIG` / bwrap `--die-with-parent` 防止宿主退出后留下孤儿。
- **Windows**：Job Object（`KILL_ON_JOB_CLOSE` + 进程数/内存/CPU + **禁止 breakaway**）+ `CREATE_NEW_PROCESS_GROUP`；取消先 `CTRL_BREAK_EVENT`，宽限后 `TerminateJobObject`。
- **子进程继承是沙箱成立的前提**：Seatbelt 的 `process-exec`/`process-fork` 放行但子进程继承同一 profile；bwrap 靠 namespace 继承；Windows 靠 Job + 令牌继承。任何只包裹 shell 本体、不覆盖 fork/exec 的方案等于没有沙箱。
- **shell 会吞掉信号**（实现期实测）：`bash -c 'kill -TERM $$'` 的结果是 `exited(143)` 而不是 `signaled(TERM)` —— shell 捕获发给自己的信号后按 `128+N` 退出。只有没有 shell 中介（argv 直接跑程序）或被外部信号杀死时，结果才是 `signaled`。文档与测试都按这个事实写，不要把 143 当成 runner 的 bug。
- **pid namespace 与 capability（实现期实测）**：`--unshare-user` 对非 root 调用者把 uid 映射为自身 uid（`id -u` 仍是 1000，不是 0）；`--cap-drop ALL` 生效（`CapEff: 0000000000000000`）；宿主 pid 在沙箱内不可见。
- **验证用例必须覆盖**：孙进程、`cmd &` 后台任务、`nohup`、`setsid` 逃逸、double-fork、管道两端进程、打开 stdio 后退出的子进程（避免 `Wait` 挂死，沿用现有 `WaitDelay` 思路）。

### 8.2 IO

`SDKJobCapabilities()` 与 `doctor --json` 的 `sdkJobs` 仅描述嵌入 SDK 的进程接口。默认 command 及 process 可在启动时绑定输入和分离输出流，等待或取消 Job；session 仍只支持同步调用。管道不代表 PTY，Job 可取消也不保证整个进程树均已收回。平台可用性看后端探测，实际隔离强度、缺口和回收结果看每次执行结果。

- 默认 `stdin` 为空（立即 EOF），避免交互式挂起；可选 `text` / `file`。
- `stdout` / `stderr` 分离采集；每流环形缓冲 + 上限 + head/tail 保留策略，截断时给出丢弃字节数（沿用现有 `limitedBuffer` 语义）。
- 编码：Windows 按 code page 探测并转 UTF-8；CRLF 保留原样，另提供归一化视图。
- 可选 PTY（Unix `openpty`、Windows ConPTY）：仅在显式请求时启用；macOS 需要 profile 放行 `openpty`/`/dev/ptmx`/`/dev/ttys*`；结果里标注"已合并 stdout/stderr、含回显"。
- 异步（后台任务）：Job 句柄、状态查询、增量输出、终止；与同步共用同一个 `ConfinedArgv` 接缝，不允许两套生命周期。异步 job 的**沙箱实例存活到 job 结束或显式 kill**，不能因为前台命令返回就清理（`--die-with-parent` 之类语义要对齐到 job 生命周期）；它与同任务的后续命令共享任务级 scratch/cache（§5.5）。

#### 8.2.1 本地 exec-server v1

Go 宿主可将 `exec-server` 子命令参数和私有标准流交给 `runner.RunExecServerCLI`，与独立 `mothx-runner` 共用同一入口。支持普通、绑定、常驻、本节后述的两种 SSH 模式，不新增监听端口或放宽策略。标准输出保留给协议，诊断写入标准错误；退出码 0 表示正常结束，2 表示参数错误，125 表示服务失败。Linux bwrap 下不需要另装独立 Runner。

- 显式启动 `mothx-runner exec-server --workspace ABS --run-id ID`，一个 Linux 子进程对应一条可信父进程独占的 stdio 连接和一个 Run。不是监听服务，不接收网络请求，不跨连接认领。父进程负责逐操作审批；不要将协议流交给模型或工作区进程。工作区和可选 `--mode strict|standard` 由宿主在启动时固定（默认 standard）。工作区不得与 Runner 状态目录重叠。只允许 command、clean、ProtectGit、FailRequire；不接受原生执行、远程、提权、额外写根、环境覆盖、共享 Shell 或 PTY。后端不可用即失败。
- 传输是有上限的逐行 JSON，一问一答，响应写阻塞超过 5 秒则终止连接，先 hello，再凭实例标识和不透明 Job 句柄执行 start/status/read/write/cancel/release。每次 start/write 绑定 Run 内调用 ID，使用不变的请求 ID 去重；相同重发返回原响应，参数冲突拒绝，释放后也不重启。断线不重发。Job 的 stdin 可选，写入有序、有界，失败关闭管道。读输出按流使用字节游标，沿用执行器的头尾保留规则，缺口显式返回；状态来自 Job，不能另起执行或生命周期实现。
- 服务仅复用一个私有 Task。断开或取消时首先取消全部 Job，再等待结束并回收 Task。限制活跃数、保留数、幂等记录数、单条时限和帧长；达到上限拒绝而不淘汰去重记录。只在正常退出路径保证执行回收，硬崩溃与无主残留另行处理。协议及用例见 [exec-server](../../examples/exec-server/README.md)。

#### 8.2.2 本地绑定配置

仅显式 --bound 接收一行有界启动配置，先于 hello，不能在请求中更换。只允许 Linux standard、一个固定工作区、command、require、Git 保护。配置绑定 Run、宿主提供的 Agent 与审批策略摘要、绝对 Shell、凭据掩码、环境白名单、经筛选的父环境和命令环境覆盖。环境只交给 SDK 命令环境构造器，不写任务状态或命令行，不回显。仍由 SDK 生成强制 deny 与每任务缓存。只支持标准系统 Shell 的 -c 调用，不接受额外写根或临时授权。配置解析失败终止服务。hello 返回启动配置的 SHA-256，后续每帧必须匹配配置和实例。摘要仅用于一致性校验，不能替代父进程审批或充当网络认证。无 --bound 时保持 §8.2.1 行为。

#### 8.2.3 本机会话常驻

- Linux 宿主显式启动 `exec-server --resident --workspace ABS --state-dir DIR`。服务身份与租期来自唯一继承的匿名 Unix SOCK_SEQPACKET 控制连接（stdin），不监听文件路径或网络端口，不接受凭裸 PID、同一 UID、摘要或 Run ID 认领。宿主保管控制端，不传给工作区命令。只允许可信宿主使用；不支持独立部署、跨宿主重连或 SSH。
- 宿主每次发送一个数据包：Run 摘要、单个空格、Run/Agent 摘要（均为 64 位小写十六进制），SCM_RIGHTS 仅传一个新建的匿名 Unix 流端点。端点承载 §8.2.2 完整协议，hello 必须声明 resident。每连接独立实例、绑定、Task、缓存、句柄和幂等记录，不能在同一服务内再次打开已消费的 Run/Agent 身份。最多同时 8 条连接，最多消费 4096 个身份，不驱逐记录。控制消息格式错误终止服务；重复、超额或工作区身份改变拒绝新连接。
- 固定同一工作区路径和文件身份、standard、command、require 与 Git 保护。首个有效绑定固定凭据掩码与环境白名单，后续连接不能更改。每条连接独立接收受限环境和命令，不能获得其他连接的策略值、输出或输入。连接关闭只取消该连接的进程树；控制端关闭或服务取消则取消所有连接并等待回收。硬崩溃不承诺清理，宿主不自动重启或重投。

#### 8.2.4 按需 SSH 子系统

Linux 远端由 SSH 管理员配置固定子系统 mothx-exec-v1，启动 exec-server --ssh-target NAME --workspace ABS。实际运行账户必须为非 root，且用户名与 NAME 中的用户名相同。每条连接只接受一次受限首帧，按顺序为版本、Run 摘要、预期工作区、授权归属摘要和目标标识。只允许精确匹配，不能设置命令环境、Shell、模式、写根、掩码或状态目录。目标名与目录用于一致性检查，身份验证由 SSH 负责。首帧后复用 §8.2.1，hello 标明 ssh、目标名、工作区及首帧摘要，后续帧校验实例和绑定。

固定 standard、require、command、Git 保护、单根 cwd、/bin/sh 与最小环境，掩码覆盖敏感系统路径、远端账户凭据和 MothX 配置。工作区须为规范路径，拒绝外部 Git 目录、符号链接与工作区替换；启动及写入时复核。只接受远端 bwrap。禁用 stdin、跨连接认领、额外写授权和原生回退，支持分页输出与停止。临时状态仅在远端创建，断连收回任务，不把权限摘要当作认证凭据。网络未隔离，使用专用账户和受控子系统。

#### 8.2.5 会话常驻 SSH 子系统

管理员独立配置 mothx-exec-resident-v1，启动 exec-server --resident --ssh-target NAME --workspace ABS。固定 §8.2.4 的实际账户、目录与 Git 身份和完整策略。一个可信宿主会话独占一条认证 SSH 连接，不监听端口，不接受重新认领。宿主每 15 秒发心跳；远端连续 60 秒无完整帧、收到 EOF、服务取消或协议损坏时结束服务并取消所有通道。每个通道单独创建实例、状态目录、Task、缓存、句柄与去重记录。最多同时 8 个，最多消费 4096 个身份，拒绝重复或超限，不驱逐。

按行串行请求/应答，命令本身可并发。每行以 LF 结束。心跳为 ping，回应 pong。通道标识为 Run/Agent 摘要（64 位小写十六进制），不是认证凭据。开通道为 +、标识、空格、§8.2.4 首帧；关闭为 -、标识。开关成功回应 ok，拒绝回应 denied。数据为 =、标识、空格、原协议 JSON，响应为原协议 JSON；内层仍限制 64 KiB（含 LF），hello 必须标明 resident 和 ssh。每次请求校验通道，沿用实例和绑定校验。关闭确认前回收该通道的进程树；不提供跨通道续跑、自动重连、重投或降级。

#### 8.2.6 本地绑定 PTY

仅本地 Linux、bwrap、standard、require、command、Git 保护的 §8.2.2 与 §8.2.3 绑定允许在首帧末尾追加 `pty:true`。hello 必须返回 `pty:true`，表示可选 PTY，不改变普通管道的语义。未协商时禁止开启，基础协议、SSH 与 SDK 公共接口不变。start 必须同时带 `pty:true` 和 `stdin:true`，回执带 `pty:true`；不支持时拒绝，不改用管道或其他后端。

每次 start 分配全新的 80×24 PTY，三路标准流接同一从端，保留 bwrap 新会话和 PID 隔离，不绑定宿主控制终端，不承诺 /dev/tty 或作业控制。初始关闭回显，子程序仍可改变终端模式；stdout 页承载合并输出，stderr 页为空，仍沿用 Job 的字节上限与游标。上层将终端控制字符作为不可信数据处理。仅接受单行可打印 UTF-8，末尾必须有一个 LF，总长不超过 2048 字节；每次输入独立审批并校验序号。禁止 EOF、控制键、窗口调整及额外写授权。启动失败、超时、取消、断线和任务结束均关闭终端；输出排空有界。禁止将会话常驻理解为终端常驻。

#### 8.2.7 本地绑定服务就绪查询（实验）

仅 Linux bwrap、standard、本地按需 `ServeBoundExec` 接受受信宿主预置的目标身份和 Docker、Podman 独立检查函数。禁止从绑定帧、环境或 CLI 获得检查函数或端点。未注入时 `hello` 不变；注入时 `services` 返回 `hostIdentity` 及非空 `queries`（仅 `docker.readiness.v1`、`podman.readiness.v1`）。身份用于与宿主先验配置比对，不是审批凭证。审批和跨连接防重由上层负责。

`op=readiness.v1` 复用版本、Run、实例、绑定摘要、请求 ID 及调用 ID 去重；仅额外允许 `hostIdentity` 和 `service`。执行前复查身份、服务白名单及工作区。检查函数只接收上下文，必须响应取消；输入断开、宿主取消或 3 秒到期即取消，不重发。结果仅 `status`（`ready`、`unreachable`、`access-denied`、`unknown`），失败只给固定错误码。禁止透传原始响应、异常、地址和命令。无内置容器客户端，不向命令开放管理端点。本阶段仅跨进程模拟，SSH 和常驻模式不开放。

#### 8.2.8 Linux Unix 就绪探针（实验）

受信宿主显式提供已存在的规范绝对套接字路径与预期对端 UID。`NewUnixReadinessProbe` 注册时只读取元数据，不连接；`Identity` 将路径、设备、inode、变更时间及预期 UID 绑定为摘要。宿主须在审批前独立锁定该摘要并纳入 `HostIdentity`，每次建连重新核对。通过 `openat2` 禁止符号链接，复查身份后经固定文件描述符连接，写请求前用 `SO_PEERCRED` 核对 UID。不可用时拒绝，不回退到直接按路径连接。UID 不能区分同用户进程，路径信任和目录保护仍由宿主负责。

`Check` 复用 §8.2.7 的回调，仅发送一次 `GET /_ping`，固定主机名、禁止代理、重定向、压缩与重试。请求和读取总计最多 3 秒，取消关闭连接。响应总量上限 8 KiB，正文最多 64 字节，仅 HTTP/1.x 200 且正文为 `OK` 才是 `ready`。连接不存在或拒绝为 `unreachable`，权限错误及 401/403 为 `access-denied`，其余有效但不能确认就绪的响应为 `unknown`。身份变化、取消、超时或无效响应返回脱敏错误。仅用模拟套接字验证，不提供默认路径、自动发现、CLI 开关或真实服务接入。

#### 8.2.9 受信目标配置（Linux SDK）

宿主显式调用 `LoadExecReadiness(configPath, workspace)`。配置由受信管理器写入，不从项目、请求或环境自动发现。仅接受工作区外、root 或当前用户所有的单链接私有普通文件，最多 4 KiB。配置及套接字从根逐级以 `openat2` 打开，拒绝符号链接、非受信所有者、组或其他人可写目录；仅允许 root 所有且有 sticky 位的非直接父级共享临时目录。工作区须规范且与绑定一致。配置限定 Docker/Podman、规范套接字、对端 UID、PID 和管理器每次启动更新的 64 位小写十六进制实例标识。

目标摘要覆盖工作区、配置文件身份与内容、目录链身份与权限、套接字身份、系统启动 ID 和进程启动时间。获批后重读配置，连接后核对对端 PID/UID，发请求前及返回结果前重验。重启、替换、改权或策略变化须重新协商与审批。服务管理器必须在重启前撤销旧配置，包括同进程重载、保留监听器等无法由内核凭据独立判断的场景；不能满足时不启用。仅在受信宿主显式接入，不增加 CLI 开关。

#### 8.2.10 受信服务管理器的发布与撤销（Linux SDK）

仅受信服务管理器调用 `PublishExecReadiness`，管理器负责先启动监听器，传入 Docker 或 Podman 的绝对路径与预期 UID/PID。SDK 每次为每个服务生成新实例随机数。沿用 §8.2.9 校验，在可信同目录写入私有临时文件、同步、验证后用 `RENAME_NOREPLACE` 发布，再同步目录。目标已存在时拒绝覆盖，包括其他管理器的配置、符号链接和异常退出遗留文件。所有管理器须遵守同一目录锁，不能允许不受信进程写入目录。

成功发布的管理器持有专属撤销句柄。先调用 `Revoke`，确认成功后才允许停止或重载服务；撤销独立于服务是否仍存活。只撤销本次发布的文件，旧句柄不能撤销新配置。失去句柄、文件身份不符或同步失败须停止自动轮换，由受信管理器核对状态，不能自动清理陌生文件。重新发布后父进程须独立重载身份并重新协商，Runtime 为新调用单独审批。没有自动重启、自动重投或从 CLI/工作区发现配置。

#### 8.2.11 管理器退出、同步失败和显式清理（Linux SDK）

`PublishExecReadiness` 只写 v2，文件和父目录同步成功后才持有专属单字节 OFD 写锁。管理器在发布期间保留句柄，不传递文件描述符；先释放锁再撤销。读取端通过独立描述符无副作用查询精确锁区间和类型。每次加载及 §8.2.9 的复查都要求同一个配置 inode 上的锁仍在。未激活、管理器退出、锁检测不支持或失败都拒绝。锁不是对同 UID 不受信写入者的认证，仍要求受信私有目录。旧版 v0.0.4 拒绝 v2；手工 v1 仍可读取，但没有发布者存活保证，不允许把 v2 自动降级为 v1。

同步、加锁或撤销失败时报告错误，未持锁的残留文件不授权、不自动覆盖。受信管理器确认原实例已停止后，先 `InspectStaleReadiness` 核对规范 v2 文件和无锁状态，再显式 `Revoke`。两步都使用目录锁、固定文件身份和内容校验，拒绝活跃、被替换、旧版或无法确认的对象。清理不依赖旧服务进程或套接字仍在。恢复时重新发布并重新审批，不能续用旧调用。

#### 8.2.12 发布时固定目标（Linux SDK v0.0.5）

v2 的 `target` 是发布时工作区路径与设备/inode、系统启动 ID、服务进程启动时间、套接字身份与服务配置的摘要。读取和执行复查均须与发布时一致，不能改用其他工作区、在原路径重建套接字后继续使用旧配置，或把重算的摘要自动当成新目标。清理仅校验文件本身和无锁状态，不要求目标仍然存在。`LoadManagedExecReadiness` 只接受受管 v2，`LoadExecReadiness` 保留手工 v1 兼容性。命令行不接受端点参数。

#### 8.2.13 受管查询专线（Linux v0.0.5）

受信父进程和子进程分别读取安装程序真实路径加 `.readiness.json` 的固定 v2 配置。父进程须独立固定目标身份并执行单次审批。`exec-server --bound --managed-readiness` 仅在本地标准按需模式接受，禁止 PTY 和命令环境；只允许握手与一次就绪查询，不提供作业操作。开关不携带地址、路径或身份。普通连接不读取配置，受信宿主须保护程序、目录和私有通信通道，不得将协议交给模型。

### 8.3 资源与时间

| 限制 | Linux | macOS | BSD | Windows |
| --- | --- | --- | --- | --- |
| wall timeout | 执行器 | 执行器 | 执行器 | 执行器 |
| CPU time | rlimit（shim） | rlimit（shim） | rlimit（shim） | Job CPU 速率 |
| 内存 | cgroups v2（可选）/ rlimit AS | 部分 rlimit | rlimit | Job 内存上限 |
| 文件大小 | rlimit FSIZE | rlimit | rlimit | 不支持 → 降级 |
| 打开文件数 | rlimit NOFILE | rlimit | rlimit | 不支持 → 降级 |
| 进程数 | cgroups pids / rlimit NPROC | rlimit NPROC | rlimit | Job 进程数 |
| 输出上限 | 执行器 | 执行器 | 执行器 | 执行器 |

- 超时语义统一：soft kill（TERM / `CTRL_BREAK`）→ 宽限期 → hard kill（KILL / `TerminateJobObject`）。
- 结果必须能区分：`exited(code)` / `signaled(sig)` / `timeout` / `canceled` / `launch-failed` / `limit-exceeded`。

### 8.4 环境变量与凭据

- 三种模式：`clean`（默认：必要项 + 显式 set）、`allowlist`、`inherit`。
- 必要项：Unix 的 `PATH`/`HOME`/`TMPDIR`/`LANG`；Windows 的 `SystemRoot`/`COMSPEC`/`PATHEXT`/`TEMP`/`TMP`/`USERPROFILE`/`ProgramFiles*`/`NUMBER_OF_PROCESSORS` 等。
- 非交互注入（默认设置，不覆盖已有值）：`TERM=dumb`、`CI=1`、`GIT_TERMINAL_PROMPT=0`、`GIT_ASKPASS=true`、`SSH_ASKPASS=true`、`PAGER=cat` 等。
- **消息语言归一化（实现期实测）**：拒绝检测匹配的是命令打印的 errno 文本，而它随 locale 变化 —— 中文环境下 `Read-only file system` 会变成"只读文件系统"，拒绝签名直接失效。因此固定 `LC_MESSAGES=C`，并丢弃 `LC_ALL`（其值保留到 `LANG`，字符编码不受影响）；调用方可用 env overlay 覆盖。
- **清理与沙箱同链、顺序有约束**：若采用"外层 `env` 包装"（srt 做法），`-u NAME` 必须排在 `NAME=VALUE` 之前，否则自身注入的代理/沙箱变量会在被调用方列入 deny 时被误删。实现上要么遵守该顺序，要么在 runner 内部直接构造最终 env（更简单，优先）。
- **凭据：默认不保护**（与 §1.0 的安全目标一致 —— 个人信息保密不是本项目目标）：
  - 默认行为：home 下的 `.env`、`~/.ssh`、`~/.aws/credentials` 等**可读、只读**；环境变量默认继承（含其中的密钥）。
  - 可选（默认关）：`credentialMask[]` 对路径做完全掩码（读、写都拒绝），复用 `mask` 处置；`credentialMaskEnv[]` 在环境构建后删除指定变量。两者都进入任务策略身份，命令每条重新解析；路径掩码可作用于工作区根之外（home 凭据通常如此）。
  - **不做** sentinel 文件副本、MITM 代理替换与 per-credential host 校验。
  - 审计日志只记录键名与是否被覆盖，**不记录值**。
- 环境清理（上面的非交互注入变量）始终生效 —— 它属于"让命令别挂住"，不属于保密措施。

### 8.5 临时文件与 argv 上限

- **匿名文件优先**：profile（macOS 若必须落盘）、bwrap 参数文件、临时脚本都用 `O_TMPFILE` / memfd / Windows 匿名句柄，通过 `/proc/<pid>/fd/<n>` 或 bwrap `--args <fd>` 传递。命名文件在 wrap 与 exec 之间可被同用户进程替换，这是必须消除的窗口。
- 兜底才用命名文件：`O_EXCL` + `0600` + 随机名 + 退出清理（异常退出也要清理，沿用现有 `CleanupCommand` 思路但交给执行器统一管理）。
- **argv 长度上限**：读 `/proc/self/auxv` 取 `MAX_ARG_STRLEN`（通常 32 页），超限时把参数落到匿名文件；fd 号用单个高位数字（dash 拒绝多位数重定向，嵌入方又会占用低位 fd）。
- 注入面清单（都要有测试）：策略路径、工作目录、环境变量值中的分隔符与换行；临时文件名；profile / landlock 规则里的路径转义（引号、反斜杠、通配符）；Windows `%TEMP%` 劫持、UNC、盘符相对路径；命令中的 `..`、符号链接、硬链接指向白名单外。
- 绝不要把用户命令字符串拼进 profile、脚本头或解释器参数之外的任何位置。

### 8.6 结果契约

`ExecResult` 至少包含：退出码、终止信号/原因、stdout/stderr（含截断标记）、耗时、实际后端、模式/级别、**`enforcement`（full/partial + 缺口列表）**、**本次实际可写根集合 `writableRoots[]`**（被拒时用来给出"当前可写：…"的可操作提示，不新增审批）、实际 shell 与能力、`Degradations[]`、`Violations[]`（违规归因结果）、清理是否完成。

接缝返回的 `ConfinedArgv`（§4.2 第 9 条）还要带上：

- `denialSignatures[]`：该后端内核拒绝时的 stderr 方言（用于把"被沙箱拒绝"与"命令自己失败"区分开）。注意这是**启发式**：普通权限错误（例如往 0400 文件写）也会打印同样的 errno 文本，`Denied` 只表示"输出看起来像内核拒绝"，不是"沙箱造成的"；精确归因要靠 P4 的系统日志/eBPF 通道。
- `runnerFailureRules[]`：启动器自身失败的判定规则（如固定前缀 `mothx-runner/sandbox: <detail>` + 专用退出码，建议 125）；
- 这两组数据让 shell 执行器与审批层**不需要懂任何平台方言**就能判断"这是边界拒绝，可以走提权；这是启动失败，应该报错"。

- `Degradation{ code, dimension(fs-read/fs-write/deny/env/rlimit/proc/pid), reason, severity(info|warn|unsafe) }` —— 没有 `net` 维度：网络不隔离是既定事实，不是降级
- 固定字段 `network: not-isolated`：每次执行都带，避免调用方误以为沙箱覆盖网络
- `Violation{ tag, rule, operation, path?, timestamp }`（来自 §9 的归因通道；采集失败不影响执行）

## 9. 违规归因与可观测性

### 9.1 违规归因（回答"被哪条规则挡住"）

命令被沙箱拒绝时，如果只看到非零退出码，用户与模型都无法自我修正。macOS 的归因已实现（P4），实现细节与最初的 tag 设想不同：

- 内核把拒绝写成统一日志的错误事件：`(Sandbox) Sandbox: zsh(1234) deny(1) file-write-create /private/tmp/x`；用 `process == "kernel" AND eventMessage CONTAINS "Sandbox:"` 订阅。
- **profile tag 不会出现在内核日志里**（macOS 26.5 实测：注释、`-D` 参数、`-f` 文件名三种注入都不回显）。因此命令对账改用**进程树**：runner 知道 shell 的 pid（`sandbox-exec` 执行 `execvp` 后 pid 不变），事件按 pid 沿 `ps` 的 ppid 链回溯到该 pid，只接受该进程树的事件。
- 每条命令启动一个 `log stream --style compact`；结果标注 `attribution: ok / failed / unavailable`。启动失败、提前退出、停止超时都只影响归因，**不影响命令执行与退出码**。
- `Violation.Rule` 固定为 `kernel-sandbox`：内核日志只给 operation、目标与时间，不暴露具体规则名；`Tag` 是 runner 的命令 tag，用于把违规关联回请求。
- 过滤 shell 启动噪声：`file-write-data /dev/dtracehelper` 与 `file-write-data /dev/tty` 是 zsh/bash 启动时的探测写，每个命令都会出现，与调用方无关。
- 短命子进程的拒绝可能来不及做父子关系检查（`cat` 读完就退出）；此时用 `log show` 在命令时间窗内按**已知 deny/mask 路径**回补，路径唯一标识该命令的保护对象。回补只发生在"已判定 denied 且实时流没有违规"时，失败不影响结果。

各平台落点：

| 平台 | 机制 | 状态 |
| --- | --- | --- |
| macOS | `log stream` + 进程树对账（tag 不进内核日志） | 已实现（P4） |
| Linux | seccomp 返回 `ERRNO` 的调用可由命令自身报错；可选 seccomp audit / bwrap 失败输出解析 | 尽力而为，MVP 只解析 bwrap/helper 的失败输出 |
| OpenBSD | pledge 违规会杀掉进程，可按终止信号归因；unveil 违规返回 `EPERM` | 尽力而为 |
| FreeBSD | jail/capsicum 失败码 | 尽力而为 |
| Windows | 令牌/Job 失败码；ETW 需要管理员 | MVP 不做 |

约束：归因通道失败**绝不影响**命令执行与结果；结果里标注 `attribution: ok / unavailable / failed`。

### 9.2 自检与记录

- `mothx-runner doctor`：逐项输出后端可用性与原因、内核/权限缺口（例如 uid 0 缺 `CAP_SETFCAP`、bwrap 能力位缺失、探测失败的真实原因）、shell 候选与能力矩阵、当前默认链、已知降级。输出要能直接贴进 issue。
- 每次执行的结构化记录：后端、级别、shell、降级项、限制、耗时、终止原因、截断字节数、违规事件。
- 可选审计日志：命令、策略摘要、结果；环境变量值脱敏；支持落文件或回调。

## 10. 目录结构建议（仅划分，不含代码）

```
mothx-runner/
  runner/                  # 公开 Go SDK（Request / Policy / Result / Runner / Task）：mothx 等 Go agent 进程内接入
  cmd/mothx-runner/        # CLI：exec / doctor / selftest / shim（自举入口）：其他 agent 快速接入
  internal/policy/         # PolicyIR、路径规范化、冲突检测、强制 deny 集
  internal/capability/     # 能力枚举、协商与降级决策（Require/Prefer/None）
  internal/shell/          # 候选链、方言表、探针、参数构造与转义
  internal/confine/        # ConfinedArgv 接缝：argv 改写、enforcement、denialSignatures、runnerFailureRules、匿名文件、清理钩子、归因 tag
  internal/exec/           # 执行器：进程树、IO 泵与限流、超时、异步任务
  internal/backend/
    none/
    linux_bwrap/           # 极简写作用域 profile（+ 可选两阶段自举/seccomp）
    linux_landlock/
    darwin_seatbelt/       # 写作用域 profile（模板 + 纯函数生成器）+ 可选 deny default
    openbsd_unveil/
    freebsd_jail/
    freebsd_capsicum/
    windows_token/         # write-restricted token（确定性 SID）+ 低完整性 + DACL + Job
    windows_appcontainer/
  internal/shim/           # fork/exec 之间施加限制的自举 shim / helper
  internal/attribution/    # 违规事件采集与对账
  internal/credentials/    # 环境/文件掩码与审计脱敏
  internal/doctor/
  docs/notes/
```

`shim` 单独成包的原因：限制施加点只在"单线程、fork 之后、exec 之前"存在，宿主进程无法安全完成；`attribution` 单独成包是因为它是旁路通道，失败不能影响主链路；`runner/` 是唯一的公开 API 边界，CLI 只是它的 JSON 外壳（§1.6）。

## 11. 测试与 CI

- **CI 矩阵**：Linux（Ubuntu 22.04/24.04、Debian、Alpine/musl）与 macOS 13/14（arm64）用原生 runner；**FreeBSD / OpenBSD / NetBSD / DragonFly 用 QEMU 虚拟机**（内核特性无法在容器里模拟）；Windows 用 QEMU 或原生 runner（视授权与镜像可得性）。
- **验证入口统一走 CLI**：每个平台都跑 `mothx-runner doctor` + `mothx-runner selftest`（逃逸用例集，输出 JSON 报告），同一份用例在不同平台上跑、报告格式一致（§13.1 C 组）。
- **逃逸用例集（每个后端都必须跑）**：
  - 写白名单外路径（`workspaceRoots` 之外：`/tmp`、`$HOME`、根的父目录）；
  - **多工作区根**：两个并列根都可写、根外不可写；嵌套根（monorepo + 子包）内层限制不被外层覆盖；根内的强制 deny 条目仍被只读覆盖；`taskCwd` 落在根外被拒且错误列出当前可写根；根被重命名/删除后下一条命令重新解析；跨文件系统与含符号链接的根；Windows 多根各自 SID 且 ACE 只传播一次；
  - **读默认全开是设计**（§1.0）：验证 home 下 `.env` / `.bashrc` / `~/.ssh` **可读且不可写**；不测"读被拒"；仅在显式开启 `credentialMask[]` 时验证掩码生效；
  - 网络：验证命令可正常联网（TCP/UDP/DNS、非 `AF_UNIX` 套接字族），且结果固定标注 `network: not-isolated`；**不测试网络阻断**（当前阶段不实现，见 §5.4）；
  - fork 炸弹、进程数超限；
  - 杀父进程、脱离进程组、**Windows Job breakaway**、double-fork；
  - 符号链接/硬链接逃逸、TOCTOU 替换、**符号链接可写根**；
  - **持久化写入**：`.git/hooks`、`.git/config`、shell 启动文件、`.mcp.json`、`.mothx/`；
  - **容器逃逸面**：`docker.sock` / `podman.sock` / `~/.colima` / `~/.orbstack` 读写均被 `mask` 挡住；容器二进制 exec 被 `deny-exec` 挡住（bwrap 无此能力时验证自报 `partial`）；
  - **终端注入**：继承终端时 `TIOCSTI`（macOS）；
  - **argv 超限**：`MAX_ARG_STRLEN` 边界，验证走匿名文件路径；
  - **x32 ABI / io_uring / request_key**（Linux seccomp）；
  - 超时后是否残留进程；
  - 超大输出、CRLF、非 UTF-8 输出、空输出；
  - `.git` 保护与一次性授权是否生效；deny carveout 预 materialize 是否覆盖"文件原本不存在"的情况；
  - **`enforcement` 自报**：构造 partial 场景（landlock 老 ABI / Windows ACL runner），验证结果为 `partial` 且列出缺口，而不是 `full`；
  - **拒绝与失败的区分**：验证 `denialSignatures` 能把"边界拒绝"与"命令自身失败"分开，`runnerFailureRules` 能识别启动器失败（固定前缀 + 专用退出码）；
  - **Windows 专项**：确定性 SID 对大小写/别名拼写收敛、重命名目录后旧 ACE 惰性、default DACL 修复后 stdio 管道可用、保留 logon SID + Everyone 时 pwsh 可启动、**硬链接别名到工作区外**（已知缺口，需记录而非假装通过）；
  - **PowerShell 专项**：`-NoProfile` 下 `$env:PATH` 可读且等于 runner 传入的值、profile 追加的 PATH 项不出现、退出码经 `exit $LASTEXITCODE` 正确回传、`-EncodedCommand` 对引号/换行/非 ASCII 不误解析；
  - **可写根一致性**：沙箱 profile 与进程内 fence 给出相同的可写根集合；
  - **提权编排**：同级/更弱请求不审批、非严格更宽报错、审批通过仅本次有效、用户拒绝后命令永久 denied。
  - **任务延续性**（§5.5）：cmd1 写入沙箱 `/tmp` 与缓存 → cmd2 可见；工作区文件跨命令可见；任务 cwd 跨命令保持而命令内 `cd` 不保持；任务 env 覆盖保持而 `export` 不保持；异步 job 在后续命令执行时仍存活；任务结束后 scratch/cache 清理（失败时保留）；中途新建的嵌套 `.git` 在下一条命令被纳入 deny 集；并发命令各自使用独立 `$TMPDIR` 子目录；模式降级后旧 ACE 惰性、升级后 materialize。
- **纯单元测试（无平台依赖）**：策略规范化与冲突检测、强制 deny 集合并、协商决策表、shell 参数构造与转义、输出截断、结果契约、路径双拼写。
- **回归基线**：与 mothx 现有行为对齐 —— `strict` 不降级、`standard` 降级并上报、macOS profile 清理；Windows 链从"busybox → powershell"改为"PowerShell → busybox → cmd"（§7.1），属**有意变更**，需单独确认。
- **归因测试**：macOS 上构造一次被拒操作，验证 `Violations[]` 能给出规则与操作；归因通道不可用时验证命令仍正常执行。

## 12. 分阶段实施

| 阶段 | 内容 | 验收 |
| --- | --- | --- |
| P0 | 抽取 PolicyIR + 平台链/协商 + `ConfinedArgv` 接缝 + 执行器 + **最小任务级 scratch**；**公开 SDK（`runner/`）+ CLI 骨架（`exec` / `doctor` / `selftest`）**；迁移 Linux（bwrap 极简 profile）与 macOS（写作用域 profile），行为对齐现状 | 现有 mothx 测试全绿 + 适用子集的逃逸用例在这两个后端通过 + `selftest` 在 Linux/macOS 跑通 |
| P1 | Shell 层（候选链/能力/回退）+ `doctor` + `enforcement`/降级结构化上报 + **强制 deny 集** + 提权编排 + **任务级延续性**（scratch/cache/cwd/env + deny 刷新） | shell 能力矩阵测试 + 各平台候选链测试 + 持久化/容器用例 + 提权编排用例 + 任务延续性用例 |
| P2 | Windows：write-restricted token（确定性 SID）+ 低完整性 + DACL + Job Object（含 deny carveout 预 materialize、default DACL 管道修复）；PowerShell → busybox → cmd 链（§7.1、§7.3.1） | Windows 逃逸用例集 + 进程树/breakaway 用例 + Windows/PowerShell 专项用例 |
| P3 | Linux landlock 回退（老 ABI 自报 partial）；OpenBSD unveil + pledge（**已实现并实测**）；FreeBSD jail（**root-only write scope + deny carveout 已实现并实测；mask 文件 fail-closed**），capsicum 未实现；NetBSD/DragonFly 明确 none（均已实测） | 对应平台（真实虚拟机）逃逸用例集 + 降级路径测试 |
| P4 | 可选加固（seccomp + 两阶段自举）、违规归因（macOS 已实现）、资源限制（cgroups/rlimit/Job）、PTY、审计日志 | 归因用例 + 限制生效用例 + 审计脱敏用例 |
| P5（可选） | 凭据掩码（opt-in，**已实现**）；`session`/`process` 作用域（**已实现**）；虚拟命令翻译（**已实现**）。网络隔离整体不在当前路线内，见 §5.4 | 各自独立验收，不阻塞主线 |

每阶段都要求"没有引入第三条执行路径"，mothx 侧集成用契约测试兜底。

**进度**：P0、P1 已实现并通过测试（含 `selftest` 12 项与提权编排）；P4 的审计日志与资源限制已实现；P3 的 Linux landlock 回退已实现（BSD 后端未开始）；P2 与 P4 其余项（seccomp、违规归因、PTY）未开始。

## 13. 风险与开放问题

1. **语言选型**：Go（与 mothx 同栈、交叉编译简单、现有代码可迁移）vs Rust（更贴近系统调用、helper 更自然）。倾向 Go + 极小 helper/shim；需确认是否引入 cgo，以及 helper 的分发与签名方式。
2. **seccomp 在 Go 中的线程语义**：`PR_SET_SECCOMP` 是线程级，必须在 shim 单线程早期施加或用 `TSYNC`；这是实现上的硬约束。因为 seccomp 已降为 P4 可选加固（§6.2），该验证也相应后置 —— 但一旦启用就必须先验证。
3. **强制 deny 集的粒度**：`.git/config` 与 `.git/hooks` 的 deny 可能误伤正常 git 流程（`git remote add`、worktree、hooks 模板）。§5.3 已给出处置表（默认 `read-only`）；一次性 Git 授权的边界见 §13.1 A2。
4. **作用域选择**：`command` / `session` / `process` 三者是否都要支持？`process` 模式收益最大但兼容性问题最多（文件工具、MCP 都要重新审视）。
5. **网络隔离**：已决定**当前阶段不做**（§5.4）。重新评估的触发条件写在该节（无人值守 + 高敏感入口、不可信仓库、用户明确提出保密要求、审计发现外泄事件）；触发时再决定 `off` 还是 allowlist + 代理，并同步评估它对提示预算与绕过率的影响。
6. **凭据掩码是否保留为 opt-in**：已决定默认不掩码（只读即可，§1.0、§8.4）。待确认：是否保留 `credentialMask[]` 这个开关 —— 保留则实现成本不高，不保留则策略模型更小。
7. **bundled bwrap**：离线/精简发行版价值高，但增加分发体积与供应链面（需要校验和与来源说明）。
8. **Windows AppContainer 的 ACL 副作用**：作为 L2 可选后端，是否值得实现？DACL 方案在 Codex/Gemini 上已验证；AppContainer 的额外收益（默认无网络）在当前阶段不成立，还与"不隔离网络"冲突，倾向**不做**。
9. **BSD 无业界先例**：调研报告未覆盖任何 BSD 产品，OpenBSD unveil/pledge 与 FreeBSD jail/capsicum 属于自研；需要真实虚拟机 CI 与专人评审，排在 P3。
10. **macOS `sandbox-exec` 弃用**：一旦移除，macOS 将失去 L1；是否需要提前准备替代路径（EndpointSecurity 需特殊授权，CLI 场景不现实）？
11. **root/管理员下是否自动启用更强后端**：建议显式配置，避免环境差异导致行为漂移（jail、WFP 都需要额外权限）。
12. **策略热更新**：运行中修改策略是否需要重启 runner？影响 `ConfinedArgv` 缓存、helper 生命周期与 deny 集构建时机（尤其 `session` 作用域）。
13. **违规归因的 Linux 方案**：是否值得接 seccomp audit / eBPF？MVP 先只解析 helper 失败输出。
14. **极简 profile 还是重型加固**：本方案默认极简（§6.2、§6.3）。若评审认为需要更强默认值，代价是 helper 复杂度、CI 成本与"执行顺畅度"下降 —— 需要明确这是谁的诉求。
15. **macOS 默认写作用域是否可接受**：默认 `allow default + deny file-write*` 意味着读不设防、`process-exec` 不限制。若不接受，只能走 `deny default` 全白名单，需要长期维护 sysctl / mach / TLS / PTY 白名单。
16. **提权路径**：已实现（P1）。严格更宽表在执行期校验、审批先于执行、授权单次有效、用户拒绝即终态并持久化（同一命令在无新授权时保持 denied）、统一拒绝标记 `[sandbox: denied under <mode> mode]`。SDK 通过 `Options.Approver` 接入审批服务；CLI 由调用方在请求里给出 `escalation.approved`。
17. **Windows 硬链接别名缺口**：NTFS 硬链接可把授权文件别名到工作区外（报告 §5.5.6 记录的缺口）。是否需要在策略层缓解（例如禁止在工作区内创建硬链接 / 预扫描），还是接受并自报？
18. **任务 scratch/cache 的保留策略**：任务结束即清理（默认）还是保留一段时间供排查？失败任务是否一律保留？保留多久、谁来清？
19. **是否跟踪命令内的 `cd`**：默认不跟踪（任务 cwd 由调用方显式更新）。若 agent 经常依赖 `cd` 延续，是否提供一个可选的"cwd 探测"（例如命令结束时写 marker 文件）？倾向不做，保持显式。
20. **宿主缓存目录是否允许共享**：`~/.npm`、`~/.cache/go-build` 等跨任务共享能显著提速，但投毒可跨任务存活（§5.5.5）。默认不共享，是否提供显式配置项？
21. **Windows shell 链顺序**：已决定 **PowerShell 优先 → busybox → cmd.exe**（§7.1、§7.3.1）。这与 mothx 现有的"内嵌 busybox 优先"不同，迁移时工具描述/prompt 文案要同步更新；需要 POSIX 语法的调用方用 `requirePOSIX` 显式声明。
22. **`readScope` 是否保留字段**：已决定 MVP 不实现（读默认全开，§1.0）。建议保留字段但不实现，避免以后真要加读限制时改策略模型。
23. **工作区根数量上限**：已决定**不设上限**。代价随根数线性增长（bwrap 多一次挂载、Seatbelt profile 变长、Windows 每根一个 SID 与首次 ACE 传播、deny 刷新扫描），因此不做静默截断也不做硬拒绝，而是把成本暴露出来：`doctor` 与每次执行记录里显示根数量与首次挂载/传播耗时，异常多时给 warning。

### 13.1 P0 开工前已定（评审确认）

**A 组：已定**

| # | 决定 |
| --- | --- |
| A1 | 强制 deny 集只保留两类：**可写根内部的治理文件**（`read-only`）+ **功能通道**（`mask` / `deny-exec`）；home 下的条目仅在 home / socket 目录被显式加入可写集时生成（§5.3） |
| A2 | 一次性 Git 授权放开 `.git` 下的 index / objects / refs / logs / worktrees；**hooks 与 config 仍只读**。授权通过**提权申请**取得（单次有效、审批先于执行、拒绝即终态），不做永久放开 |
| A3 | `mode` 与 `failMode` 拆分：`strict → mode=strict + failMode=require`；`standard → mode=standard + failMode=prefer`；`none → mode=none` |
| A4 | 删除 `tmp` 字段；大小上限与是否持久作为任务 scratch 的属性 |
| A5 | 最小任务级 scratch 进 P0；P0 验收只列适用子集；**P0/P1 的 Linux 链是 bwrap → none**（landlock 在 P3） |
| A6 | **SDK + CLI 双外壳**（§1.6）：同一套核心，SDK 进程内调用（mothx），CLI 走 JSON（其他 agent）；不是二选一 |

**B 组：具体做法（已定）**

| # | 做法 |
| --- | --- |
| B1 | P0 头两天做 spike：在 Linux（bwrap）与 macOS（Seatbelt）各制造一次"写可写范围外"的拒绝，采集 stdout/stderr/退出码原文，固化到 `testdata/denial-signatures/`；同时采集"启动器自身失败"样本（bwrap 缺失、profile 被拒、令牌创建失败）。字段结构定为 `{ match: substring\|regex, stream: stdout\|stderr, exitCode?: int }`，样本集进单测 |
| B2 | 三种处置按 §5.3 的"处置 × 后端"对照表实现；bwrap 无 `deny-exec` → 结果自报 `partial` 并列缺口 |
| B3 | strict 模式的可写集合 = `extraWritable[]` + 任务 scratch；**不加 noexec**（go build 产物、npm scripts、venv 都要执行），写进"已知取舍"，并加一条测试"scratch 里编译出的可执行文件可以运行" |
| B4 | `taskCwd` 默认 `workspaceRoots[0]`；根不存在直接报错并列出仍然存在的根，不静默回退 |
| B5 | scratch 放 `<stateDir>/tasks/<taskID>/`；任务结束清理，失败任务保留 3 天；runner 启动时清扫超期残留；`doctor` 报告残留数量与占用 |

**C 组：验证方式（已定）**

- 用 **QEMU 虚拟机**跑对应平台的测试：FreeBSD / OpenBSD / NetBSD / DragonFly 各自镜像；Windows 用 QEMU 或 CI 原生 runner（视授权与镜像可得性）。
- 验证入口统一为 **CLI**：`mothx-runner doctor`（环境诊断）+ `mothx-runner selftest`（跑逃逸用例集并输出 JSON 报告）。同一份用例在 Linux/macOS 原生与 BSD/Windows 虚拟机里跑，报告格式一致。
- 待验证项：macOS `log stream` 归因可行性（P4 前）、Windows 三条平台事实（P2 前）、landlock ABI 与 partial 自报（P3 前）。

## 14. 与 mothx 的集成

- **接入方式**：mothx 走 **SDK**（`runner/` 公开包，进程内调用，任务上下文放 mothx 会话、异步 job 交给 mothx 的 JobManager）；其他 agent 走 **CLI**（JSON，上下文落盘、`--task-id` 复用）。两者共享同一套语义（§1.6）。
- **多工作区映射**：mothx 的项目目录与 `GetAdditionalDirectories()` 一起映射为 `workspaceRoots[]`（`strict` 全部只读、`standard` 全部可写，与现状一致）；`extraWritable[]` 只用于任务 scratch、工具缓存这类与工作区无关的授权。
- `internal/sandbox` 逐步退化为 runner 的薄适配层：保留 `Level` / `Manager` 语义，但映射要**拆成两个字段**（§13.1 A3）—— `strict → mode=strict + failMode=require`、`standard → mode=standard + failMode=prefer`、`none → mode=none`；降级信息从单个 error 升级为结构化列表。
- `internal/tools/bash.go` 改用执行器：进程组、输出限流、超时、异步任务不再各写一份；`runtimeForShell` 之类的散落逻辑收进 Shell 层。
- 迁移期允许双实现并存，但必须有契约测试保证行为一致，并明确删除条件；禁止新增第三条路径。
- 结果里的 `Degradations[]` 与 `Violations[]` 需要向上投影到工具结果与 UI（当前用户看不到"哪些维度没被强制""被哪条规则挡住"）。
- 集成前必须评审的冲突点：
  - 现有 Linux 策略**故意保持 `.git` 可见**（含一次性 Git 授权），新增强制 deny 集（`.git/hooks`、`.git/config` 只读）不能破坏正常 git 流程 —— 授权边界见 §13.1 A2；
  - 现有默认策略**保留宿主网络**，与业界"默认拒绝 + 代理"相反 —— 本方案确认**保持现状且不实现网络隔离**（§5.4），只需在结果与 UI 中固定标注 `network: not-isolated`；
  - 现有 macOS 用命名临时 profile 文件，迁移到 `-p` 内联 + `-D` 参数化后要同步清理 `CleanupCommand` 逻辑；
  - 现有 Windows 候选链是"内嵌 busybox → powershell.exe"，新链是"PowerShell → busybox → cmd.exe"（§7.1），迁移后工具描述/prompt 文案与 `requirePOSIX` 的用法要同步更新。
- 审批层对齐：mothx 的 `yolo` 只控制 agent 模式，不绕过沙箱、allow 规则与**硬性高风险命令保护**。该硬保护集必须保持极小（少数几条、默认极少触发），其余判断交给沙箱与审计；新增 ask 规则按 §1.5 的提示预算评审。
- **异步提权**（实现期补齐）：`StartEscalated(ctx, grant, req)` 与同步版共享同一套校验与单次消费；授权在启动时消耗，任务模式不变。
- **模式状态存会话日志**：`strict`/`standard`/`none` 的切换作为 `sandbox/mode` 事件追加到会话日志，重启靠重放恢复；该事件 **log-only，不进模型上下文**（避免模型据此试探边界）。
- **拒绝标记与提权路径投影到工具结果**：统一的拒绝标记（如 `[sandbox: denied under <mode> mode]`）+ 提权所需的"目标模式 + 非空理由"成对参数（字段名接 mothx 现有审批服务，不引入第二套 schema），让模型有明确的"申请更宽权限或停下解释"路径，而不是自己找绕过办法（§1.5 第 5 条）。
- `enforcement: partial` 必须投影到 UI 与工具描述，避免用户误以为沙箱是完整边界（尤其是 Windows 的硬链接与读不设防缺口）。
