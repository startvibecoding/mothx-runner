# 编码 Agent 中 Sandbox 与 Shell 关系调研报告

> 调研时间：2026-12-13
> 调研方式：直接阅读产品源码与官方文档，而非二手总结
> 主要代码版本：
> - `openai/codex` main 分支，commit `48056df0`（2026-12-12）
> - `google-gemini/gemini-cli` main 分支（2026-12 拉取）
> - `anthropics/sandbox-runtime` main 分支（2026-12 拉取，Claude Code 沙箱底层开源实现）
> - `deepseek-ai/deepseek-harness` master 分支（2026-12 拉取，DeepSeek Harness / dsh）
> - Claude Code 官方文档（code.claude.com，2026-12 版本）

---

## 1. 问题定义：为什么 Sandbox 和 Shell 的关系是核心问题

Shell 是编码 Agent 唯一能把模型意图变成真实系统行为的通道，也是 prompt injection 最终落地的地方。模型输出的一段字符串，经过 shell 解释器后可能产生：

- 命令替换与管道（`$(...)`、反引号、`|`）
- 变量展开、通配符、别名
- 进程派生（fork/exec），子进程默认继承父进程的全部权限
- 网络连接、文件删除、持久化（写 profile、写 hook）

因此「命令审核（approval）」和「执行隔离（sandbox）」必须被理解为两个独立的层：

- **审批层回答：这个动作该不该允许？**（规则引擎、分类器、人工确认）
- **沙箱层回答：就算允许执行，它能访问到什么？**（OS 内核强制）

只做审批不做隔离，一个绕过审批的命令就能拿到完整用户权限；只做隔离不做审批，用户体验崩塌且边界外动作无法决策。本报告调研的所有产品，本质上都是在这两个层之间做不同取舍。

---

## 2. 三种组合范式

通读各产品代码后，sandbox 与 shell 的组合方式可以归纳为三种范式：

| 范式 | 做法 | 代表产品 | 隔离强度 |
|---|---|---|---|
| **包装式（argv wrapping）** | 不改变 shell 本身，在 shell 进程的 argv 外面再套一层 OS 沙箱启动器，shell 成为沙箱的子进程 | Codex、Claude Code、Gemini CLI、DeepSeek Harness（dsh） | 中（主机原生机制） |
| **环境式（container/VM）** | shell 根本不在主机上运行，而是在容器或虚拟机里的独立环境中，主机只通过 API/协议与之通信 | SWE-agent、OpenHands、Devin | 高（namespace 或内核隔离） |
| **裸奔式（无强制隔离）** | 不提供 OS 级边界，只在 prompt/工具层做行为约束，shell 直接以用户身份执行 | Aider、OpenCode、Cline 系 | 无 |

一个关键观察：**头部产品正在收敛到同一个技术栈**——macOS 用 Seatbelt（`sandbox-exec` + SBPL），Linux 用 bubblewrap + seccomp，Windows 用受限令牌（Restricted Token）+ Job Object。差异主要在工程细节，而不是机制选择。

---

## 3. Codex 的跨平台实现（源码级）

Codex 的沙箱代码集中在两个 crate：

- `codex-rs/sandboxing/`：平台无关的策略转换层，负责把 `PermissionProfile` 翻译成各平台的启动命令
- `codex-rs/linux-sandbox/`：Linux 沙箱 helper 的实际实现（独立可执行文件 `codex-linux-sandbox`）
- `codex-rs/windows-sandbox-rs/`：Windows 实现（前序报告已详述，本报告不重复）

### 3.1 总体调用链

`SandboxManager::transform()`（`sandboxing/src/manager.rs`）是唯一入口：

1. 解析 `SandboxSelection`（显式指定 vs 平台默认）
2. 选择后端 `SandboxType`（`MacosSeatbelt` / `LinuxSeccomp` / `WindowsRestrictedToken` / `WindowsMxc` / `None`）
3. 调用对应后端的 `prepare()`，**原地改写 `exec.command`**——把原本的 `[shell, args...]` 改写成 `[sandbox_launcher, sandbox_args..., --, shell, args...]`
4. spawn 层对改写后的命令做普通进程启动（PTY 或 pipe）

注意这个设计：**spawn 层对沙箱无感知**。`sandboxing/src/spawn.rs` 里的 `spawn_process()` 只是启动传入的 argv，沙箱语义完全由 argv 改写承载。唯一例外是 Windows 受限令牌后端，它需要走专门的 session launcher。

### 3.2 macOS：Seatbelt 后端

代码：`sandboxing/src/seatbelt.rs`（1077 行）+ 四个 `.sbpl` 策略模板。

**启动器路径硬编码**，防止 PATH 注入：

```rust
/// When working with `sandbox-exec`, only consider `sandbox-exec` in `/usr/bin`
/// to defend against an attacker trying to inject a malicious version on the PATH.
pub const MACOS_PATH_TO_SEATBELT_EXECUTABLE: &str = "/usr/bin/sandbox-exec";
```

**最终 argv 形状**：

```text
/usr/bin/sandbox-exec -p <完整SBPL策略> -D<参数名>=<路径> ... -- <shell> <shell参数...>
```

`-p` 内联策略文本，`-D` 把路径参数化（避免路径转义问题），`--` 之后是被包裹的真实命令。

**基础策略**（`seatbelt_base_policy.sbpl`）的核心是默认拒绝 + 最小放行：

```scheme
(version 1)
(deny default)

; child processes inherit the policy of their parent
(allow process-exec)
(allow process-fork)
(allow signal (target same-sandbox))
(allow process-info* (target same-sandbox))
```

几个值得注意的工程细节：

1. **子进程继承策略**：`process-exec` 放行意味着 shell 可以派生任意子进程，但所有子进程继承同一沙箱，无法通过 fork 逃逸。
2. **sysctl 白名单**：枚举了 CPU 检测、内存信息等几十个 sysctl，注释说明参考了 Chrome 的沙箱策略；还专门为 Python `ProcessPoolExecutor` 和 Java/PyTorch 加了兼容项。
3. **TLS 依赖**：系统 libcurl 需要 TrustEvaluationAgent 做证书校验，单独放行：

```rust
// System libcurl needs this service for TLS; keep it out of Unix-only profiles.
const MACOS_SEATBELT_TLS_TRUST_POLICY: &str =
    "(allow mach-lookup (global-name \"com.apple.TrustEvaluationAgent\"))\n";
```

4. **PTY 支持**：显式放行 `openpty()`、`/dev/ptmx` 和 `/dev/ttys*`，保证交互式 shell 能检测到 TTY。
5. **终端注入防护**：继承终端的场景下，显式拒绝 `TIOCSTI`（向终端输入队列伪造输入），防止沙箱内命令给「退出沙箱后的 shell」注入命令：

```rust
// Deny injecting input into the shell that resumes after this child.
if profile == MacosSeatbeltProfile::ProcessWithInheritedTerminal {
    policy_sections.push(format!("(deny file-ioctl (ioctl-command {}))", libc::TIOCSTI));
}
```

6. **文件策略的 union 语义处理**：Seatbelt 的写授权是并集，多个可写根嵌套时，代码会重新计算每个 grant 的排除子路径，保证嵌套根的限制不会被外层 grant 覆盖。同时保护只读路径的祖先目录，防止通过重命名可写目录把后代移出策略边界。

7. **符号链接可写根默认拒绝，只给 CODEX_HOME 开一个显式 opt-out**（`seatbelt.rs` `normalize_writable_root_for_sandbox`）。错误信息本身就是操作手册，连配置项位置都写进了报错：

```rust
if !allow_symlinks && let Some(symlink) = nested_symlink_component(root.as_path()) {
    return Err(SeatbeltPreparationError::FileSystem(format!(
        "writable root {} contains symlink component {}; symlinked writable roots are not supported.\n\
         If this writable root is at or beneath CODEX_HOME and you trust its symlink targets, \
         set `allow_symlinked_codex_home = true` at the top level of `$CODEX_HOME/config.toml` \
         (normally `~/.codex/config.toml`) on the execution host, then restart Codex or its executor. \
         This opt-out trusts targets outside CODEX_HOME and targets changed between commands. \
         It does not apply to other writable roots.",
        root.display(), symlink.display(),
    )));
}
```

排除路径同时保留「逻辑路径 + 解析后物理路径」两种拼写，防止 symlink 切换后绕过：

```rust
fn write_exclusions(paths: Vec<AbsolutePathBuf>) -> Result<Vec<AbsolutePathBuf>, SeatbeltPreparationError> {
    let mut exclusions = Vec::with_capacity(paths.len());
    for path in paths {
        let logical = normalize_top_level_alias_for_sandbox(path)?;
        let resolved = normalize_path_for_sandbox(logical.as_path())
            .filter(|resolved| resolved != &logical);
        exclusions.push(logical);
        exclusions.extend(resolved);
    }
    Ok(exclusions)
}
```

网络策略（`seatbelt_network_policy.sbpl`）默认不放行；启用时追加 `network-outbound` 等规则，并只允许 AF_SYSTEM 本地套接字和 DNS/TLS 相关的 mach 服务。

> **优雅度：★★★★★。** 策略模板用 `include_str!` 编译进二进制、路径全部 `-D` 参数化，Rust 侧只做「数据 → 结构化策略」的纯函数转换，没有任何 shell 字符串拼接；报错即文档，用户不需要翻源码就能自救。扣一星是因为嵌套 grant 的 union 重算逻辑非常烧脑，普通贡献者很难安全修改。

### 3.3 Linux：bubblewrap + seccomp 双保险

代码：`linux-sandbox/src/`，由独立 helper 二进制执行。README 明确了职责划分：

> The helper uses bubblewrap for filesystem and namespace isolation, and seccomp for syscall filtering. `src/seccomp.rs` installs `PR_SET_NO_NEW_PRIVS` and the seccomp filters.

**调用链**：

```text
codex (主进程)
  └─ codex-linux-sandbox --sandbox-policy-cwd <path> --command-cwd <path>
       --permission-profile <JSON> [--managed-network <JSON>] [--use-legacy-landlock]
       -- <shell> <args...>
       ├─ install seccomp filter (in-process)
       ├─ PR_SET_NO_NEW_PRIVS
       └─ exec bwrap <mount/namespace args> -- <shell>
```

权限策略以 JSON 序列化传给 helper，而不是传命令行片段——保证策略数据与 shell 语法完全隔离。

**bwrap 参数构造**（`linux-sandbox/src/bwrap.rs`）：

```rust
let mut args = vec![
    "--new-session".to_string(),
    "--die-with-parent".to_string(),
    // ... filesystem mounts ...
    "--unshare-user".to_string(),
    "--unshare-pid".to_string(),
    "--unshare-ipc".to_string(),
    "--unshare-net".to_string(),   // 网络隔离时
    "--chdir".to_string(),
    "--cap-drop".to_string(), "ALL".to_string(),
    "--".to_string(),
];
```

设计要点：

1. **显式 `--unshare-user`**：不依赖 bwrap 的自动行为（uid 0 时自动行为会被跳过），同时阻止通过宿主 procfs 的 root/cwd/fd 链接做 ptrace 探测。
2. **`--cap-drop ALL` + `--die-with-parent`**：丢弃所有 Linux capabilities，父进程退出即杀整棵进程树。
3. **文件系统默认只读**：`--ro-bind / /` 绑定整个根为只读，可写根用 `--bind` 叠加，敏感路径（`.git`、`.codex`、`.agents`）保持只读，与 macOS 语义对齐。
4. **seccomp 只装在当前线程**（`seccomp.rs` 注释）：策略只让子进程继承，不影响整个 CLI 主进程。
5. **`PR_SET_NO_NEW_PRIVS` 按需启用**：注释指出 setuid 版 bwrap 依赖特权，所以只在需要 seccomp 或 Landlock 时才设置，避免破坏 setuid 部署。
6. **WSL 特殊处理**：
   - WSL1 无法创建 user namespace，进入 bwrap 路径的沙箱命令直接拒绝（`WSL1_BWRAP_WARNING`）
   - WSL2 走正常 Linux 路径；WSLg 的重复 distro 根会被隐藏，防止绕过路径掩码
   - 专门用 seccomp 限制 VM socket，因为 WSL2 可通过 interop socket 启动 Windows 进程
7. **Transparent TCP 模式**：helper 内置用户态 TCP 栈，需要 `/dev/net/tun`，私有 DNS 把最多 8192 个域名映射到 `198.18.0.0/15` 合成地址，连接经中继按策略审批，实现「非 HTTP 原生协议（如 psql）也能被代理管控」。

**标志性做法一：两阶段 re-exec，先 bwrap 后 seccomp**（`linux_run_main.rs`）。同一个 helper 二进制跑两遍：

```rust
// Outer stage: bubblewrap first, then re-enter this binary in the
// sandboxed environment to apply seccomp. This path never falls back
// to legacy Landlock on failure.
...
// Inner stage: apply seccomp/no_new_privs after bubblewrap has already
// established the filesystem view.
if apply_seccomp_then_exec {
    let caps = rustix::thread::capabilities(None)
        .unwrap_or_else(|err| panic!("failed to verify Linux sandbox capabilities: {err}"));
    if !caps.effective.is_empty() || !caps.permitted.is_empty() {
        panic!("Linux sandbox retained effective or permitted capabilities");
    }
    if let Err(e) = apply_sandbox_policies_to_current_thread(...) {
        panic!("error applying Linux sandbox restrictions: {e:?}");
    }
    exec_or_panic(command);
}
```

为什么必须分两段：seccomp 过滤器要在文件系统视图建立之后、真实命令 exec 之前装入，且装入前先断言 capability 集合为空——把「cap-drop ALL 是否真的生效」变成一个会 panic 的硬校验，而不是信任 bwrap 的参数。

**标志性做法二：seccomp 规则按攻击面精确建模，而不是一刀切封 syscall**（`seccomp.rs`）。

`socket` 不是被封死，而是只放行 `AF_UNIX`，其余返回 EPERM：

```rust
// For `socket` we allow AF_UNIX (arg0 == AF_UNIX) and deny everything else.
let unix_only_rule = SeccompRule::new(vec![SeccompCondition::new(
    0, // first argument (domain)
    SeccompCmpArgLen::Dword,
    SeccompCmpOp::Ne,
    libc::AF_UNIX as u64,
)?])?;
add_syscall_rules(&mut rules, libc::SYS_socket, vec![unix_only_rule.clone()]);
add_syscall_rules(&mut rules, libc::SYS_socketpair, vec![unix_only_rule]);
```

还专门处理了 x32 ABI 的旁路——架构检查挡不住 x32 调用者，必须把带 `X32_SYSCALL_BIT` 的号也注册：

```rust
const X32_SYSCALL_BIT: i64 = 0x4000_0000;
// x32 shares AUDIT_ARCH_X86_64, so the architecture check alone
// does not enforce these restrictions for x32 callers.
rules.insert(nr | X32_SYSCALL_BIT, syscall_rules.clone());
```

`io_uring` 三兄弟在所有模式下无条件封死，注释解释了原因：它可以不经过 `socket()` 调用就创建 AF_VSOCK 套接字。`request_key` 也被封——它能召唤宿主 helper 在网络 namespace 之外发请求。

**标志性做法三：受限读策略从空文件系统起步，而不是只读根再打补丁**（`bwrap.rs` `create_filesystem_args`）：

```rust
let mut args = if resolved.has_full_disk_read_access {
    // Read-only root, then mount a minimal device tree.
    vec!["--ro-bind", "/", "/", "--dev", "/dev"]
} else {
    // Start from an empty filesystem and add only the approved readable
    // roots plus a minimal `/dev`.
    let mut args = vec!["--tmpfs", "/", "--dev", "/dev"];
    // ... only approved readable roots get --ro-bind ...
};
```

默认白名单只含系统级路径（`/bin`、`/usr`、`/nix/store`、`/run/current-system/sw` 等），注释明确「不允许平台默认值悄悄扩大到用户数据」。

**版本兼容与回退**（README 原文）：

- 系统 bwrap 存在但**版本过老不支持 `--argv0`**：走 no-`--argv0` 兼容路径，inner re-exec 用 helper 自身 argv[0]
- 系统 bwrap 缺失：回退到随 Codex 分发的 bundled bwrap（`codex-resources/bwrap`），并在启动时告警
- bwrap 无法创建 user namespace：同样启动告警

**Legacy Landlock**：保留了基于 Landlock 的文件系统后端作为兼容模式，但受限读策略不支持，且托管网络必须用 bwrap（`uses_legacy_landlock()` 要求 `requested && !enforce_managed_network`）。

> **优雅度：★★★★。** 两阶段 re-exec 是教科书级的「用机制保证顺序」，seccomp 条件化规则比 syscall 黑名单精细得多，每个非常规拦截都有注释解释具体攻击路径。不够优雅的地方：helper 靠 argv 传十几个 flag、状态机散落在 `linux_run_main.rs`（1665 行），且 `PR_SET_NO_NEW_PRIVS` 的「按需启用」是对 setuid bwrap 的妥协，新人容易误改。

### 3.4 沙箱不可用时的语义

`manager.rs` 区分两种偏好：

```rust
if preference == SandboxablePreference::Require && sandbox == SandboxType::None {
    return Err(SandboxTransformError::SandboxUnavailable);
}
```

- **Require（强制）**：沙箱不可用直接报错，拒绝执行
- **Prefer（偏好）**：允许降级为无沙箱执行
- 文件系统 helper 操作没有沙箱时一律报错

这是「fail-open 还是 fail-closed」的显式开关，而不是写死的行为。

---

## 4. Claude Code 的实现

依据官方文档 `code.claude.com/docs/en/sandboxing` 与 `sandbox-environments`，底层基于开源包 `@anthropic-ai/sandbox-runtime`。

### 4.1 边界范围：只包 shell，不包其他工具

Claude Code 明确列出沙箱内与沙箱外的对象：

- **沙箱内**：Bash、PowerShell、Monitor 工具命令及其全部子进程
- **沙箱外**：
  - 内置文件/Web 工具（Read、Edit、Write、WebFetch、WebSearch）——走权限规则而非沙箱
  - MCP 服务器、command hooks、plugin monitors、LSP 服务器——以完整权限在主机运行
  - mod 内 `$.process` 启动的程序

这与 Codex 的边界划分几乎一致：**shell 是唯一执行任意代码的工具，所以只包 shell；其他工具不产生任意代码执行，用声明式权限规则 gate。**

### 4.2 平台矩阵

| 平台 | 强制机制 | 外部依赖 |
|---|---|---|
| macOS | Seatbelt | 无，系统自带 |
| Linux | bubblewrap | `bubblewrap` + `socat`（中继代理） |
| WSL2 | bubblewrap，同 Linux | 同上 |
| 原生 Windows | **不支持，命令无沙箱运行**；官方建议改用 WSL2 | — |

可选的 seccomp 过滤器（增加 Unix domain socket 阻断）通过 `npm install -g @anthropic-ai/sandbox-runtime` 安装；`/sandbox` 面板的 Dependencies 标签会列出 ripgrep/bwrap/socat/seccomp 缺失项。

### 4.3 默认策略与两种模式

默认边界（文档表格）：

| 访问类型 | 默认值 |
|---|---|
| 写 | 工作目录、每用户临时目录、显式添加的目录；受保护路径保持 deny |
| 读 | 机器大部分内容，包括 `~/.ssh`、`~/.aws/credentials` |
| 网络 | 无直接路由，所有连接经本机代理按 allowed domains 校验，域名白名单初始为空 |
| 环境变量 | 继承，含其中的密钥 |

两种沙箱模式：

- **Auto-allow**：沙箱内命令自动批准、不弹窗；但 deny 规则命中、关键路径上的 `rm`、`git push` 等 ask 规则仍强制走人工流程
- **Regular permissions**：即使在沙箱内也保留常规确认弹窗

### 4.4 两个逃生舱与 fail-open 设计

1. **Unsandboxed retry**：命令在沙箱内失败后，Claude 可以请求在沙箱外重试（`allowUnsandboxedCommands` 控制）
2. **默认 fail-open**：平台不支持沙箱或启动依赖检查失败时，默认无沙箱继续运行；组织托管场景可设置 `sandbox.failIfUnavailable: true` 改为启动即退出

对比 Codex：两者都提供显式的 fail-open/closed 开关，但默认值相反——Claude 默认 fail-open（优先可用性），Codex 的 Require 模式 fail-closed（优先安全）。

### 4.5 凭据保护

Claude Code 提供比 Codex 更完整的凭据层方案：

- 凭据文件掩码（sentinel 副本替换，代理在出网时替换真实值）
- 环境变量掩码、AWS 请求重新签名
- 环境清理（`environmentSanitization`）
- 防本地地址绕过：解析到 loopback 的主机名也会被拦截

### 4.6 全进程隔离：Sandbox Runtime

除 per-command 沙箱外，`srt` 命令可把**整个 Claude Code 进程**（含文件工具、MCP、hooks）放进同一 Seatbelt/bwrap 边界。其自带强制 deny：`.git/hooks`、`.git/config`、`.mcp.json`、`.claude/commands`、shell 启动文件等，防止 Agent 通过写配置持久化未沙箱的恶意代码。文档同时指出 Linux 下 deny 列表在启动时一次性构建，会话中新建的嵌套仓库不在覆盖内——这是与 macOS 运行时判定的已知语义差异。

### 4.7 源码级标志性做法（anthropics/sandbox-runtime）

**做法一：macOS 下用 `env` 做外层包装，环境清理与沙箱在同一条 argv 链里完成**（`macos-sandbox-utils.ts`）：

```typescript
const wrappedCommand = quote([
  'env',
  ...unsetEnvArgs,    // -u NAME，先剔除 deny 列表里的凭据变量
  ...setEnvArgs,      // NAME=sentinel，再覆盖掩码变量
  ...proxyEnvArgs,    // 代理与 MITM CA 配置
  '/usr/bin/sandbox-exec',
  '-p',
  profile,
  shell,
  '-c',
  command,
])
```

注释里有一条关键的顺序约束：`-u` 必须排在 `NAME=VALUE` 前面，这样 srt 自己的代理变量即使被调用方列入凭据 deny 名单也能存活。

**做法二：Linux 下用 `O_TMPFILE` + `--args` 绕过 argv 长度上限并消除 TOCTOU**（`linux-sandbox-utils.ts`）：

```typescript
// The fd the `--args` file is opened on: a single digit, since dash rejects
// multi-digit redirections, and high, since embedders hand the command low fds.
const BWRAP_ARGS_FD = 9

// A profile is an unnamed file (O_TMPFILE): written at wrap time, kept open
// here, and opened again by the string bwrap runs through /proc/<pid>/fd/<n>.
// Nothing is named at any point, so there is nothing for anyone to substitute
// between the wrap and the execution.
const O_TMPFILE = 0o20000000 | fs.constants.O_DIRECTORY
```

它甚至自己读 `/proc/self/auxv` 计算 `MAX_ARG_STRLEN`（32 页），超限时把参数文件落到匿名 inode 而不是命名临时文件——命名文件在 wrap 和 exec 之间可被同用户进程替换。

**做法三：凭据哨兵（sentinel）按「每个凭据独立 injectHosts」防洗白**（`credential-sentinel.ts`）：

```typescript
// Each credential carries its own `injectHosts` list, and substitution is
// gated per sentinel: a sentinel is swapped to its real value only when the
// destination matches THAT credential's hosts. This prevents laundering
// credential A through credential B's allowlisted host.
export const SENTINEL_PREFIX = 'fake_value_'
```

哨兵还做长度匹配填充，让 `Content-Length` 在替换前后保持不变，代理可以原样转发头部；填充字符不含 shell/URL 元字符，保证不引用也能穿过 `env`。

**做法四：uid 0 场景的 CAP_SETFCAP 探测，错误信息直接给出内核版本背景**：

```typescript
export const CAP_SETFCAP_MISSING_MESSAGE =
  "running as uid 0 without CAP_SETFCAP in this process's capability bounding set - on " +
  'kernels that enforce the CAP_SETFCAP requirement for mapping uid 0 into a user namespace ' +
  '(Linux 5.12 and distribution backports) every sandboxed command fails while writing a uid ' +
  'map ("Operation not permitted"). Grant CAP_SETFCAP to this process, or run as a non-root user'
```

**做法五：违规检测不靠返回码，而是流式解析系统日志**（`startMacOSSandboxLogMonitor`），每条命令带随机 logTag，内核 deny 事件经 `log stream` 回传并和命令注册表对账：

```typescript
const logProcess = spawn('log', [
  'stream', '--predicate',
  `(eventMessage ENDSWITH "${sessionSuffix}")`,
  '--style', 'compact',
])
```

> **优雅度：★★★★★。** 这是本报告调研中工程密度最高的实现：每个技巧都对应一个具体的内核机制或攻击路径，注释密度接近「为什么」与「是什么」一比一；`O_TMPFILE` 匿名参数文件和 per-credential host 列表都是能直接搬进安全设计教材的方案。唯一不优雅的是文件体量——单文件近 4000 行，抽象层次偏多，外部贡献者上手成本高。

---

## 5. Gemini CLI 的实现（源码级）

Gemini CLI 的沙箱代码在 `packages/core/src/sandbox/`，按平台分三个 `SandboxManager` 实现，统一接口 `prepareCommand(): Promise<SandboxedCommand>`。

### 5.1 macOS：临时文件策略

`macos/MacOsSandboxManager.ts` 与 Codex 的关键差异：**策略写临时文件而非 `-p` 内联**：

```typescript
return {
  program: '/usr/bin/sandbox-exec',
  args: ['-f', tempFile, '--', finalCommand, ...finalArgs],
  // ...
};

private writeProfileToTempFile(profile: string): string {
  const tempFile = path.join(os.tmpdir(),
    `gemini-cli-seatbelt-${Date.now()}-${Math.random().toString(36).slice(2)}.sb`);
  fs.writeFileSync(tempFile, profile, { mode: 0o600 });
  return tempFile;
}
```

基础策略（`baseProfile.ts`）与 Codex 类似（`deny default` + `system.sb` 导入处理未文档化的内部依赖），但有两类 Codex 没有的显式封锁：

- **Docker socket 封锁**：`/var/run/docker.sock` 及用户目录下 `.docker/run`、`.colima`、`.orbstack`、`.rd` 等全部 deny
- **容器二进制与服务封锁**：docker/dockerd/podman/colima 等可执行文件 `deny process-exec`，`com.docker.*` mach 服务拒绝

治理文件（`.git` 等）和密钥文件（`.env`/`.env.*`）通过后追加的 deny 规则保护，注释说明依赖「SBPL 后序规则优先」的求值语义。

### 5.2 Linux：--unshare-all 起步

`linux/bwrapArgsBuilder.ts`：

```typescript
const bwrapArgs: string[] = [
  '--unshare-all',
  '--new-session',
  '--die-with-parent',
];
if (networkAccess) {
  bwrapArgs.push('--share-net');
}
bwrapArgs.push(
  '--ro-bind', '/', '/',
  '--dev', '/dev',
  '--proc', '/proc',
  '--tmpfs', '/tmp',
);
```

与 Codex 的差异：从 `--unshare-all`（全部 namespace 隔离）开始，需要网络时再 `--share-net` 反向放行；Codex 是逐个显式 unshare。挂载点按目标路径长度排序，保证父目录先于子目录绑定。forbidden 路径用 tmpfs remount-ro 或绑定 `/dev/null` 做掩码；密钥文件用 `find` 扫描后逐个 bind 掩码文件。

**标志性做法一：手写经典 BPF 字节码封 ptrace，不依赖任何 seccomp 库**（`LinuxSandboxManager.ts`），按四种架构分别给出审计架构号和 syscall 号：

```typescript
const instructions = [
  { code: 0x20, jt: 0, jf: 0, k: 4 },                          // Load arch
  { code: 0x15, jt: 1, jf: 0, k: AUDIT_ARCH },                 // arch 不符跳到 kill
  { code: 0x06, jt: 0, jf: 0, k: SECCOMP_RET_KILL_PROCESS },  // Kill
  { code: 0x20, jt: 0, jf: 0, k: 0 },                          // Load nr
  { code: 0x15, jt: 0, jf: 1, k: SYS_ptrace },                // ptrace 跳到 ERRNO
  { code: 0x06, jt: 0, jf: 0, k: SECCOMP_RET_ERRNO | EPERM }, // ERRNO
  { code: 0x06, jt: 0, jf: 0, k: SECCOMP_RET_ALLOW },         // Allow
];
const buf = Buffer.alloc(8 * instructions.length);
// 逐条按 BPF 结构写 uint16/uint8/uint32
```

**标志性做法二：用 `sh -c` 做 fd 重定向中继，bwrap 经 `--args` 匿名读取**：

```typescript
bwrapArgs.push('--seccomp', '9');
const argsPath = this.writeArgsToTempFile(bwrapArgs);
const shArgs = [
  '-c',
  'bpf_path="$1"; args_path="$2"; shift 2; exec bwrap --args 8 "$@" 8< "$args_path" 9< "$bpf_path"',
  '_', bpfPath, argsPath, '--', finalCommand, ...finalArgs,
];
return { program: 'sh', args: shArgs, ... };
```

参数文件用 NUL 分隔、0600 权限写入，退出时清理。

> **优雅度：★★★。** 手写 BPF 是「零依赖」思路下的硬核选择，字节码短小且每一行都有注释，可读性反而比某些封装库高；但它只封了 ptrace 一个 syscall，防护宽度明显小于 Codex/srt 的条件化规则集，且依赖命名临时文件（虽有 0600），不如 srt 的 `O_TMPFILE` 干净。`sh -c` 内嵌重定向字符串也引入了一层引号心智负担。

### 5.3 Windows：C# 原生 helper

`windows/WindowsSandboxManager.ts` 不依赖 PowerShell 做隔离，而是调用编译好的 `GeminiSandbox.exe`（C#），机制为受限令牌 + Job Object + 低完整性级别（Low Integrity）。治理文件在沙箱启动前由主机侧 touch 预创建——与 Codex「deny carveout 预先 materialize」的思路一致。

### 5.4 虚拟命令翻译

Gemini 把内部文件操作翻译成沙箱内原语：

```typescript
if (command === '__read') {
  command = '/bin/cat';
} else if (command === '__write') {
  command = '/bin/sh';
  args = ['-c', 'cat > "$1"', '_', ...args];
}
```

即 Agent 不直接执行写文件工具，而是翻译成 shell 内最小命令，保证所有文件操作都落在同一沙箱边界内。

> **优雅度（macOS/Windows 部分）：★★★★。** 显式封锁 docker.sock 与容器二进制是三家中独有的「防容器逃逸」意识，`-f` 临时文件策略避免了超长 argv 问题，Windows 直接用 C# helper 绕开 PowerShell 自身限制也是务实选择。扣分点：临时文件方案在 wrap 与 exec 之间存在替换窗口，且清理依赖回调，异常退出时可能残留。

---

## 5.5 DeepSeek Harness（dsh）：把沙箱做成可替换插件（源码级）

> 源码：`deepseek-ai/deepseek-harness` master 分支（2026-12 拉取，MIT）。dsh 是 DeepSeek 开源的「一切皆插件」Agent Harness，基于 Cordis 内核。它的沙箱不是产品内部模块，而是一个有稳定契约的**服务插件**，这是它与前三家最大的架构差异。

### 5.5.1 核心架构：`ctx.sandbox` 服务与 `confine()` 接缝

沙箱能力被抽象成一个独立服务，shell 执行器只依赖它的接口，不依赖任何具体后端：

```typescript
// packages/sandbox/sandbox-local/src/index.ts
async confine(argv: readonly string[], policy: SandboxPolicy, signal?: AbortSignal)
  : Promise<ConfinedArgv>

// 返回值不是进程，而是「改写后的 argv + 一组判定事实」
interface ConfinedArgv {
  argv: string[]                              // 包装后的完整启动命令
  enforcement: SandboxEnforcement             // 'full' | 'partial'
  denialSignatures: readonly string[]         // 内核拒绝时的 stderr 方言
  runnerFailureRules: readonly RunnerFailureRule[] // 启动器自身失败的判定规则
}
```

shell 侧的 `SandboxBashExecutor` 继承本地执行器，只把「准备 argv」这一步替换成 `ctx.sandbox.confine(...)`，其余进程管理、后台任务逻辑全部复用：

```typescript
// packages/shell/bash-sandbox/src/index.ts
static override inject = ['subprocess', 'sandbox', 'sandboxPolicy']

private confine(command: string, policy: SandboxPolicy, signal?: AbortSignal) {
  return this.ctx.sandbox.confine(['bash', '-c', command], policy, signal)
}
```

`danger-full-access` 是显式的**不设防模式**而不是更宽的沙箱 profile——执行器直接走父类本地执行，不经过 `confine()`：

```typescript
if (mode === 'danger-full-access') {
  return SandboxBashExecutor.decorateResult(
    await super.execute(spec),
    result => ({ ...result, sandbox: { mode, denied: false } }),
  )
}
```

### 5.5.2 模式状态：会话日志即存储，没有外部配置文件

三档模式与 Codex/Claude 同构：`read-only`（默认 fail-safe）、`workspace-write`、`danger-full-access`。但运行时切换模式不写配置文件，而是往会话日志追加一条 `sandbox/mode` 事件，靠重放恢复：

```typescript
// packages/sandbox/sandbox-policy/src/session-mode.ts
export const SANDBOX_MODES: readonly SandboxMode[] =
  ['read-only', 'workspace-write', 'danger-full-access']

// THE write path: the switch IS its event; nothing mutates mode state out of band.
export function setSandboxMode(session: Session, mode: SandboxMode): void {
  session.append('sandbox/mode', { mode })
}
```

注释明确了设计意图：两个会话永远看不到彼此的状态，重启后靠事件重放存活，且该事件不进模型上下文（log-only）。

### 5.5.3 平台链：按平台先定链，多候选才探测，全部 fail-closed

```typescript
// 平台链：Linux 两级回退，macOS/Windows 单候选
const PLATFORM_CHAINS: Record<string, readonly SandboxRunner[]> = {
  linux: ['bwrap', 'landlock'],
  darwin: ['seatbelt'],
  win32: ['windows-acl'],
}
```

选择逻辑有一条很克制的规则：**单候选不探测**（没有仲裁对象），多候选才按顺序做功能性探测，且每个候选只探测一次、结果缓存：

```typescript
private chainVerdict(): SelectedRunner | 'unavailable' {
  const chain = /* platform chain */;
  const [first, ...rest] = chain
  if (first === undefined) return 'unavailable'
  if (rest.length === 0) return { runner: first, enforcement: STATIC_ENFORCEMENT[first] }
  for (const runner of chain) {
    const enforcement = this.probeRunner(runner)
    if (enforcement !== 'unusable') return { runner, enforcement }
  }
  return 'unavailable'   // 没有可用后端 → 命令永远不执行
}
```

探测不是 `--version` 这种静态检查，而是真跑一遍最小 profile 下的 `true`，例如 bwrap：

```typescript
function defaultProbeBwrap(timeoutMs: number): boolean {
  const probe = spawnSync('bwrap',
    [...bwrapProfileArgs({ mode: 'read-only', workspaceRoot: '/' }), '--', 'true'],
    { timeout: timeoutMs, stdio: 'ignore' })
  return probe.status === 0
}
```

### 5.5.4 Linux：bwrap 优先，Landlock 原生 addon 兜底

bwrap profile 只有 56 行，极简：

```typescript
// packages/util/bwrap/src/index.ts
export function bwrapProfileArgs(policy: SandboxPolicy): string[] {
  const args = ['--ro-bind', '/', '/', '--dev', '/dev',
                '--unshare-pid', '--proc', '/proc', '--die-with-parent']
  if (policy.mode === 'workspace-write') {
    args.push('--tmpfs', '/tmp')
    for (const root of workspaceWritableRoots(policy)) args.push('--bind', root, root)
  }
  return args
}
```

bwrap 不可用时回退到自研 Node 原生 addon 的 Landlock 启动器（`@deepseek-ai/node-addon-system/landlock-run`），把策略翻译成 Landlock allow-list：

```typescript
// packages/sandbox/sandbox-local/src/profiles.ts
export function landlockProfileArgs(policy: SandboxPolicy): string[] {
  const readWrite = ['/dev/null']
  if (policy.mode === 'workspace-write') {
    readWrite.push('/tmp', ...workspaceWritableRoots(policy))
  }
  return landlockGrantArgs({ readOnly: ['/'], readWrite })
}
```

老内核 Landlock ABI 能力不足时，启动器在每次受限执行的 stderr 上**自报 partial enforcement**，上层据此把 `enforcement` 标成 `partial` 而不是假装完整。

### 5.5.5 macOS：TS 内直接生成 SBPL，单候选不探测

```typescript
export function seatbeltProfileArgs(policy: SandboxPolicy): string[] {
  const forms = ['(version 1)', '(allow default)', '(deny file-write*)',
    `(allow file-write* (literal ${sbplString('/dev/null')}))`]
  const roots = writableRoots(policy)
  if (roots.length > 0) {
    forms.push(`(allow file-write* ${roots.map(r => `(subpath ${sbplString(r)})`).join(' ')})`)
  }
  return ['-p', forms.join(' ')]
}
```

注释里有一条防漂移设计：Seatbelt 的可写根和进程内 fs fence 共用同一个 `writableRoots()` 纯函数，两个执行面不可能给出不一致的边界。

### 5.5.6 Windows：纯 Node + koffi FFI 的受限令牌 runner（与 Codex 的关键对比）

这是本章最值得细看的部分。dsh 没有像 Codex 那样建专用账号、防火墙/WFP、私有桌面、Job Object，而是用 koffi FFI 在**同用户进程**内直接造 write-restricted token。

**标志性做法一：确定性 SID 取代随机 SID + 状态文件。** Codex 把随机 capability SID 持久化在 `$CODEX_HOME/cap_sid`；dsh 直接对规范化工作区路径做 SHA-256，派生出自定义授权机构（authority 4）下的 `S-1-4-x-y`：

```typescript
// packages/sandbox/sandbox-windows-acl/src/workspace-sid.ts
export function workspaceWriteSid(workspaceRoot: string): string {
  const digest = createHash('sha256').update(workspaceRoot, 'utf8').digest()
  const first = (digest.readUInt32LE(0) % (2 ** 30 - 1)) + 1
  const second = (digest.readUInt32LE(4) % (2 ** 30 - 1)) + 1
  return `S-1-4-${first}-${second}`
}

// 私有临时目录用带固定第三子授权机构的独立身份，域隔离
export function tempWriteSid(tempDir: string): string {
  const digest = createHash('sha256').update('temp\0', 'utf8').update(tempDir).digest()
  // ...
  return `S-1-4-${first}-${second}-1`
}
```

输入必须是 `realpath` 规范化路径：大小写/别名拼写收敛到同一个 SID；重命名目录则派生新 SID，旧 ACE 成为惰性残留。因为 SID 可确定性重算，工作区根 ACE 只需传播一次，之后全部走 exact-ACE skip（O(1)），且崩溃后没有任何状态文件需要恢复。

**标志性做法二：restricting list 按模式精确裁剪，连封堵哪个知名 SID 都有攻击路径注释。**

```typescript
// packages/sandbox/sandbox-windows-acl/src/token.ts
export function createRestrictedToken(api, currentToken, logonSid, writeSids, known, mode) {
  const restrictingSids = buildRestrictingSids(mode === 'read-only'
    ? [logonSid, known.world]                                    // 只读：无任何写 SID
    : writeSids.length === 0
      ? (() => { throw new Error('workspace-write requires at least one write SID') })()
      : [logonSid, known.world, ...writeSids])
  // ...
  const created = api.createRestrictedToken(currentToken,
    abi.DISABLE_MAX_PRIVILEGE | abi.WRITE_RESTRICTED,
    0, null, 0, null,
    restrictingSids.length / abi.SID_AND_ATTRIBUTES_SIZE, restrictingSids, tokenSlot)
  // ...
}
```

文件头注释记录了实测结论：logon SID + Everyone 是进程初始化/DLL 加载/CNG 的保活组，缺一个 pwsh 就崩（0xC0000142 / 0xE0434352）；**Authenticated Users 被两档模式同时剔除**——既封死了 C 盘根目录 `AU:(AD)` 树创建逃逸，也让 WMI CIM 不可用；INTERACTIVE/LOCAL 同样剔除，封掉 Public 目录的可写授权。只读模式下 restricting list 不带写 SID，因此历史遗留的工作区 ACE 在 pass-2 检查下天然惰性，降级后无需撤销任何东西。

**标志性做法三：往 token 的 default DACL 里合并 restricting SID 全控制 ACE，修复匿名管道 pass-2 失败。**

```typescript
// 受限令牌原样继承用户 default DACL，其中没有 restricting SID，
// 导致子进程 stdio 匿名管道创建即 ERROR_ACCESS_DENIED（Node 报 spawn EPERM）
const result = api.setEntriesInAclW(1,
  buildExplicitAccess(sidPtr, abi.GRANT_ACCESS, abi.FILE_ALL_ACCESS),
  currentDacl, newDaclSlot)
```

新对象自带 DACL 能过 pass-2，但对象能否创建仍由父容器 DACL 决定——授权树之外的文件依旧建不出来，没有放宽边界。

**标志性做法四：诚实标注 partial，不承诺做不到的事。**

```typescript
const STATIC_ENFORCEMENT = { /* ... */, 'windows-acl': 'partial' }
```

文件头注释列出三个硬边界：NTFS 硬链接可把授权文件别名到工作区外路径、读操作完全不受限、被其他 AppContainer 用 package SID 加过 ACL 的树低完整性子进程读不了。另外强制降完整性到 Low（`S-1-16-4096`），否则强制标签不生效。

**失败契约**：runner 任何一步失败都打印 `windows-acl-run: <detail>` 并以 127 退出，子进程永远不会在无令牌状态下被拉起；退出码镜像经过全 32 位实测（含 0xC0000005 这类 NTSTATUS 场景），不做截断重映射。

### 5.5.7 同轮提权编排：拒绝即事实，提权先审批

dsh 把「模型被拒后如何申请更宽权限」做成了一套独立且 fail-closed 的编排（`escalation.ts`），bash 和 fs 两个工具族共用：

```typescript
// 严格更宽表：在执行期检查，不写进工具 schema
export const WIDER_MODES: Record<string, readonly SandboxMode[]> = {
  'read-only': ['workspace-write', 'danger-full-access'],
  'workspace-write': ['danger-full-access'],
}
```

模型看到的拒绝标记和提权提示是统一词汇，与具体是内核拒绝还是 fs fence 拒绝无关：

```typescript
export function sandboxDenialMarker(mode: SandboxMode): string {
  return `[sandbox: file access denied under ${mode} mode]`
}
```

`approveEscalation()` 的顺序是：同级/更弱请求直接返回不审批 → 非严格更宽报错 → 无审批服务/无 agent 报错 → 审批通过才授予且只对本次调用有效 → 用户拒绝则该命令永久停在 denied：

```typescript
case 'rejected':
  throw new SandboxEscalationError(
    `the user rejected escalating this ${subject} to "${mode}"; it stays denied, ` +
    'so stop and explain instead of working around it',
    'SANDBOX_ESCALATION_REJECTED')
```

`sandbox_permissions` 与 `justification` 必须成对出现、理由必须是非空句子，这些 schema 表达不了的约束全部在执行期硬校验。

### 5.5.8 PowerShell 版本应对：纯函数候选链，不做版本门禁

与 Codex 思路一致——不读版本号做门禁，按「知名路径 → PATH（含 Store 别名）→ 5.1 兜底」顺序探测，且整个解析是输入的纯函数：

```typescript
// packages/shell/pwsh-local/src/resolve.ts
export function candidatePwshPaths(env: NodeJS.ProcessEnv = process.env): string[] {
  const programFiles = env.ProgramFiles ?? 'C:\\Program Files'
  const systemRoot = env.SystemRoot ?? 'C:\\Windows'
  const candidates = [join(programFiles, 'PowerShell', '7', 'pwsh.exe')]
  for (const entry of (env.PATH ?? '').split(';')) {
    const trimmed = entry.trim().replace(/^"|"$/g, '')
    if (trimmed.length === 0) continue
    candidates.push(join(trimmed, 'pwsh.exe'))
  }
  candidates.push(join(systemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe'))
  return candidates
}
```

Store 版执行别名是 reparse point，用 `lstat` 而不是 `stat` 探测——后者跟随目标会撞上 ACL 报 EACCES；任何探测异常都返回 false（安全答案）。

### 5.5.9 优雅度评价

> **插件接缝与整体架构：★★★★★。** 沙箱是有结构化契约的服务、shell 执行器零改动即可换后端，这是四家中解耦最彻底的设计；`ConfinedArgv` 把「怎么启动」和「怎么判定拒绝/失败」一起作为数据返回，上层不需要懂任何平台方言。模式状态走会话事件重放、可写根走共享纯函数防漂移，都是小而准的机制设计。

> **Linux/macOS 后端：★★★★。** 56 行的 bwrap profile 和 TS 内 SBPL 生成可读性极佳，Landlock 老 ABI 的 partial 自报是诚实的优雅降级。扣分点：bwrap 链里**没有 seccomp 层**（对比 Codex 的两阶段和 srt 的 seccomp 生成器），syscall 攻击面完全依赖 bwrap/namespace 默认行为，防护宽度略逊。

> **Windows ACL runner：★★★★。** 确定性 `S-1-4` SID 消除状态文件、default DACL 修复管道、每个剔除的知名 SID 都附实测逃逸路径，工程注释质量与 srt 同级；纯 Node FFI 完成全部令牌操作也很硬核。但它的边界客观上弱于 Codex：同用户 write-restricted token 没有网络隔离、没有 Job Object、没有私有桌面，且自认硬链接别名和读不设防两个 partial 缺口——适合定位成「文件系统作用域」而非通用安全边界，dsh 官方文档也是这么表述的。

> **提权编排：★★★★★。** 执行期严格更宽校验、审批先于执行、单次有效、拒绝即终态，且把 schema 无法表达的成对参数约束全部硬校验，是审批层与沙箱层协作的范本。

---

## 6. 环境式隔离：容器与 VM 派

### 6.1 SWE-agent：容器内持久 shell + ACI

依据官方架构文档（swe-agent.com/latest/background/architecture）：

1. `SWEEnv` 初始化 SWE-ReX Deployment，启动本地 Docker 容器（或 Modal/AWS 上的远程容器）
2. 容器内启动一个**持久 shell 会话**，所有命令在同一 shell 中顺序执行
3. SWE-ReX 安装 ACI（Agent-Computer Interface）元素作为 shell 内自定义工具
4. Agent 的 `forward()` 解析模型动作，经 shell 会话执行，stdout/stderr 作为 observation 返回

隔离完全由容器边界承担：每个任务一个预构建镜像（含仓库指定 commit 和测试依赖），数百容器可并行，rollout 异常不影响主机。其安全模型的关键不在命令审核，而在「shell 从一开始就不在主机上」。

### 6.2 OpenHands：Runtime 容器 + REST 动作服务

依据官方文档与 OpenHands 论文：

- 每个会话启动一个 Docker 容器（OH runtime image，基于用户提供的 base image 构建）
- 容器内运行 **Action Execution REST API server**，持有 bash shell、Jupyter、浏览器、插件
- 主机后端通过 REST 把 `CmdRunAction`（bash）、`IPythonRunCellAction`（Python）等动作发给容器，返回 observation
- 工作区目录挂载进容器

`RUNTIME=docker` 为默认；另有 `process`（直接在主机跑，无隔离）和 `remote` 后端。企业版用 Runtime API 分配预热 pod。

### 6.3 Devin：每会话独立 VM，Brain/Body 分离

依据 Cognition 官方文档：

- **Brain**：无状态云端推理服务，位于 Cognition 云
- **Devbox**：完整 Ubuntu VM（裸金属实例，含 shell、编辑器、浏览器、Docker），每个会话一台隔离机器
- 两者经 WebSocket（443）通信

VM 级隔离是本报告调研的最强边界（独立内核），代价是启动成本；Devin CLI 另有 `--sandbox` 模式，在 OS 级沙箱内运行且只允许 autonomous 权限模式，网络连接触发确认。

### 6.4 容器/VM 派的共同弱点

第三方分析（PandaStack）指出两个结构性问题：

1. **Docker daemon 攻击面**：容器编排器必须能访问 docker socket，而该 socket 等价于主机 root——边界在编排器处开口，而编排器恰恰处理模型输出
2. **共享内核**：namespace/cgroup 对意外故障是强边界，对蓄意攻击弱得多；microVM（Firecracker 等）才提供内核级隔离

---

## 7. 无沙箱派

### 7.1 Aider：无任何强制边界

依据源码审计（llm-safe-haven 项目）：

- 无沙箱、无权限系统、无工具 hook、无网络隔离
- 所有操作以完整用户权限直接执行
- **唯一安全机制是 git**：每次编辑自动 commit，可 `/undo` 回滚；git 提供审计轨迹但不提供执行边界

### 7.2 OpenCode：prompt 层权限

- 提供 allow/ask/deny 三态权限，按工具和路径模式匹配
- 但官方与第三方均确认这是**行为约束层，不是 OS 级边界**
- 真实案例：plan mode 禁用编辑工具后，模型改用 shell 里的 `sed` 完成同样修改——工具限制可被等价工具路径绕过

这印证了一个核心结论：**工具层限制（tool-level restriction）不是安全边界，因为 shell 本身就是图灵完备的替代路径。**

---

## 8. 外部独立验证：GuardFall 四档分类

云安全联盟（CSA）2026 年发布的 GuardFall 报告对 11 个主流开源 Agent（合计约 54.8 万 GitHub stars）做了 shell 注入实测，按防护形态分四档：

| 档位 | 特征 | 代表 |
|---|---|---|
| 第一档 | 静态过滤器，可被高级绕过 | Hermes 等 |
| 第二档 | 先分词再匹配，但不模拟 shell 展开 | Cline、Roo-Code |
| 第三档 | 无静态防护，完全依赖人工确认或沙箱 | Aider、Plandex、Open Interpreter |
| 第四档 | 默认在沙箱内运行，但提供关闭沙箱的配置项 | OpenHands、SWE-agent |

报告的核心警告：**第四档产品的「沙箱 opt-out」开关使其在用户为方便关闭沙箱时重新暴露全部弱点**，CI 场景尤其常见。

---

## 9. 横向对比总表

| 产品 | 平台 | 沙箱机制 | 包裹对象 | 网络策略 | 不可用时默认行为 | 审批与沙箱关系 |
|---|---|---|---|---|---|---|
| Codex | macOS | Seatbelt（`-p` 内联） | shell 及其子进程 | 策略追加，默认拒 | Require 报错 / Prefer 降级 | 完全独立两层 |
| Codex | Linux | bwrap + seccomp + NNP | 同上 | namespace 隔离 + 代理/透明 TCP | 同上 | 独立两层 |
| Codex | Windows | 受限令牌 + Job + DACL | 整个 session | 防火墙 + WFP | 报错 | 独立两层 |
| Claude Code | macOS | Seatbelt | 仅 Bash/PS/Monitor | 本机代理 + 域名白名单 | **默认 fail-open** | 独立，auto 模式可联动 |
| Claude Code | Linux/WSL2 | bwrap + socat（+可选 seccomp） | 同上 | 网络 namespace + 代理 | fail-open，可配 fail-closed | 独立 |
| Claude Code | Windows | 无（建议 WSL2） | — | — | — | 仅审批层 |
| Gemini CLI | macOS | Seatbelt（`-f` 临时文件） | 全部工具（含虚拟命令翻译） | 默认拒，可放行 | 偏好降级 | 独立两层 |
| Gemini CLI | Linux | bwrap（`--unshare-all`） | 同上 | 全隔离，`--share-net` 反向放行 | 降级 | 独立两层 |
| Gemini CLI | Windows | C# helper（令牌+Job+低完整性） | 全部工具 | helper 控制 | — | 独立 |
| dsh | Linux | bwrap（无 seccomp），Landlock addon 兜底 | shell 执行器（bash/pwsh 可换插件） | 只读根+工作区可写绑定，老 ABI 自报 partial | 链上逐级回退，全不可用 fail-closed | 独立服务 |
| dsh | macOS | Seatbelt（TS 内生成 SBPL） | 同上 | deny file-write* + 子路径放行 | 单候选，执行期拒绝 fail-closed | 独立服务 |
| dsh | Windows | 同用户 write-restricted token（koffi FFI，确定性 S-1-4 SID） | 同上 | 低完整性+restricting list，自认 partial（硬链接/读不设防） | 失败 exit 127，永不无令牌拉起 | 独立服务 |
| SWE-agent | 跨平台 | Docker 容器 | 容器内持久 shell | 镜像内控制 | 无法启动即失败 | 沙箱为主，审批弱 |
| OpenHands | 跨平台 | Docker runtime + REST | 容器内全部动作 | 容器网络策略 | 可选 process 后端（无隔离） | 独立两层 |
| Devin | 云端/CLI | 每会话 VM | 完整环境 | VM 网络策略 | 失败即终止 | 独立两层 |
| Aider | 跨平台 | 无 | — | — | — | 仅 git 回滚兜底 |
| OpenCode | 跨平台 | 无（prompt 层权限） | — | — | — | 审批即唯一层 |

---

## 9.5 标志性做法与优雅度总评

「优雅」在此按四个工程标准评判：机制是否最小化、是否有 TOCTOU/字符串拼接等隐患、注释是否解释了攻击路径、可维护性如何。

| 实现 | 标志性做法 | 优雅度 | 一句话评价 |
|---|---|---|---|
| Codex macOS | `include_str!` 模板 + `-D` 参数化 + 报错即文档 | ★★★★★ | 纯函数式策略生成，没有一行 shell 拼接 |
| Codex Linux | 两阶段 re-exec + 条件化 seccomp + 空文件系统起步 | ★★★★ | 机制保证顺序，硬校验 cap 为空；状态机偏复杂 |
| Claude srt macOS | `env` 外层包装 + 系统日志流违规检测 | ★★★★★ | 环境清理与沙箱同链完成，归因可审计 |
| Claude srt Linux | `O_TMPFILE` 匿名 `--args` + per-credential injectHosts | ★★★★★ | 从根上消除替换窗口和凭据洗白 |
| Gemini Linux | 手写 BPF 字节码 + `sh -c` fd 中继 | ★★★ | 零依赖硬核，但防护宽度和临时文件方案略逊 |
| Gemini macOS/Win | `-f` 临时文件 + 显式封 docker.sock + C# helper | ★★★★ | 防容器逃逸意识强，存在替换窗口 |
| dsh 插件接缝 | `ctx.sandbox.confine()` 结构化契约，后端可整体替换 | ★★★★★ | 解耦最彻底，shell 执行器零感知换后端 |
| dsh Linux/macOS | 56 行 bwrap profile + TS 生成 SBPL + Landlock partial 自报 | ★★★★ | 极简可读，但 bwrap 链无 seccomp，防护宽度略逊 |
| dsh Windows | 确定性 `S-1-4` SID + default DACL 修管道 + 剔除 AU/INTERACTIVE | ★★★★ | 无状态文件、注释含实测逃逸路径；无网络/Job 隔离且自认 partial |
| dsh 提权编排 | 执行期 WIDER_MODES 校验 + 审批先于执行 + 单次有效 | ★★★★★ | 拒绝即终态，schema 外约束全部硬校验 |
| SWE-agent | 容器内持久 shell + ACI 工具注入 | ★★★★ | 隔离边界最干净，编排器 socket 是固有开口 |
| OpenHands | Runtime 容器 + REST 动作服务 | ★★★★ | 客户端-服务端抽象清晰，process 后端可一键关掉隔离 |
| Devin | 每会话独立 VM + Brain/Body 分离 | ★★★★★ | 内核级边界，代价是成本与启动延迟 |
| Aider | 无沙箱，git 自动 commit 兜底 | ★★ | 极简但边界完全不存在，undo 不是安全控制 |
| OpenCode | prompt 层三态权限 | ★★ | 行为约束而非边界，`sed` 即可等价绕过 |

**总评**：最优雅的不是隔离最强的，而是 **Claude srt、Codex 与 dsh 这一类「策略即数据、执行无感知」的设计**——策略层产出结构化数据，OS 机制负责强制，两层之间没有字符串这种模糊接口。dsh 更进一步把这条接缝本身做成可替换的服务插件，代价是包数量与抽象层次增多；VM 派（Devin）边界最硬但属于「用资源换简洁」；无沙箱派的 git/prompt 方案在工程上可以很简洁，但在安全语义上不成立。

---

## 10. 设计模式与可复用结论

1. **沙箱与 shell 的标准组合是「argv 包装」而非「替换 shell」**。所有主机级方案都保留用户选择的 shell（pwsh/bash/zsh），只在其外层套沙箱启动器。这保证 shell 语义、profile、用户习惯不变，隔离对用户透明。

2. **spawn 层应与策略层解耦**。Codex 的做法是策略层只负责改写 argv，spawn 层无感知地启动——这让同一套执行代码可服务本地、远程、容器所有场景。

3. **子进程继承是沙箱成立的前提**。无论 Seatbelt 还是 bwrap，核心保证都是「shell 派生的任意子进程无法逃逸边界」。如果沙箱只包裹 shell 本体而不覆盖 fork/exec，等于没有沙箱。

4. **默认拒绝（deny default）+ 显式枚举是唯一可靠的起点**。三个主流产品的基础策略完全一致；差别只在白名单的工程维护。

5. **版本兼容靠能力探测与回退链，不靠版本号门禁**：
   - bwrap 过老不支持 `--argv0` → 兼容路径
   - bwrap 缺失 → 内置 bundled 二进制
   - shell 可用性 → 真跑 `Write-Output ok` 而非解析版本
   - WSL1 等能力缺失环境 → 显式拒绝并说明原因

6. **fail-open/fail-closed 必须是显式配置**。Codex（Require/Prefer）、Claude（failIfUnavailable）都把这个取舍交给用户和组织策略，而不是写死。无人值守场景应强制 fail-closed。

7. **持久化攻击面需要独立保护**。各产品都把 `.git/hooks`、`.git/config`、shell 启动文件、MCP 配置、`.codex/.claude` 目录列为强制 deny——因为 Agent 写这些文件等于在下次启动时注入未沙箱代码。

8. **网络隔离的终点是代理而非黑名单**。单纯封端口（如 Codex Windows 的 WFP）是补充层；主路径都是「无直接路由 + 代理按域名/身份校验」，Gemini/Claude 还会拦截解析到 loopback 的主机名防绕过。

9. **工具层限制不是安全边界**。OpenCode 被 `sed` 绕过的案例证明：只要 shell 可用，禁用某个编辑工具没有安全意义。真正的边界必须在 OS 层。

10. **容器方案的软肋在编排器与共享内核**。处理模型输出的组件同时持有 docker socket（≈root），是容器派的结构性开口；高安全要求应上 microVM 做内核隔离。

11. **安全层不应依赖被判定对象**。Codex 用 tree-sitter（独立语法解析）而非真实 PowerShell 做命令判定，避免「用可能被攻击的运行时审核攻击自身」；真实运行时 AST 解析只作为辅助路径。

12. **把沙箱接缝做成可替换服务，是多后端时代的演进方向**（dsh 实证）。`confine(argv, policy) → ConfinedArgv` 把启动包装与拒绝/失败方言一起作为数据返回，shell 执行器不感知 bwrap、Seatbelt、受限令牌甚至远程 E2B 的差异；配合「单候选不探测、多候选探测一次」「partial 必须自报」两条规则，可在不牺牲 fail-closed 语义的前提下自由替换后端。

---

## 11. 已知局限与风险提示

- 主机级沙箱（Seatbelt/bwrap/受限令牌）不是 VM：不隔离内核，不隔离同主机同身份的其他进程，提权模型的隔离强度依赖多个假设同时成立。
- 读侧普遍弱于写侧：默认允许读大部分文件，凭据保护需要额外配置掩码；能读就能经允许的出网通道外泄。
- Linux 下部分 deny 列表在启动时一次性构建，会话中新建路径可能不在覆盖内（Claude/Gemini 均有此语义）。
- 沙箱 opt-out 开关普遍存在，GuardFall 实测证明这是最常见的实际失效路径。
- 本报告未覆盖的产品（Cursor、Amazon Q、Windsurf 等）需单独审计；不能因市场知名度推断其隔离强度。

---

## 12. 参考来源

**源码**
- openai/codex：https://github.com/openai/codex（commit 48056df0）
  - `codex-rs/sandboxing/src/seatbelt.rs`、`linux.rs`、`bwrap.rs`、`manager.rs`、`spawn.rs`
  - `codex-rs/linux-sandbox/src/`（bwrap.rs、seccomp.rs、linux_run_main.rs、README.md）
- google-gemini/gemini-cli：https://github.com/google-gemini/gemini-cli
  - `packages/core/src/sandbox/` 各平台实现
- anthropics/sandbox-runtime：https://github.com/anthropics/sandbox-runtime
  - `src/sandbox/macos-sandbox-utils.ts`、`linux-sandbox-utils.ts`、`credential-sentinel.ts`
- deepseek-ai/deepseek-harness：https://github.com/deepseek-ai/deepseek-harness
  - `packages/sandbox/`（sandbox、sandbox-local、sandbox-policy、sandbox-windows-acl）
  - `packages/shell/`（bash-sandbox、pwsh-local/resolve.ts）、`packages/util/bwrap/`

**官方文档**
- Claude Code Sandboxing：https://code.claude.com/docs/en/sandboxing
- Claude Code Sandbox Environments：https://code.claude.com/docs/en/sandbox-environments
- SWE-agent Architecture：https://swe-agent.com/latest/background/architecture/
- OpenHands Runtime Architecture：https://docs.openhands.dev/openhands/usage/architecture/runtime
- OpenHands Sandboxes：https://docs.openhands.dev/openhands/usage/sandboxes/overview
- Devin Enterprise Deployment：https://docs.devin.ai/enterprise/deployment/overview

**第三方研究**
- CSA GuardFall: Shell Injection Defeats AI Coding Agent Guardrails（2026-06）：https://labs.cloudsecurityalliance.org/wp-content/uploads/2026/07/CSA_research_note_guardfall-ai-coding-agent-shell-injection_20260711-csa-styled.pdf
- llm-safe-haven Aider 审计：https://github.com/pleasedodisturb/llm-safe-haven
- PandaStack 沙箱分析：https://www.pandastack.ai/blog/how-to-run-swe-agent-in-a-sandbox/
- OpenCode plan mode 绕过分析：https://supportblog.ch/opencode-when-an-ai-agent-circumvents-plan-mode/
