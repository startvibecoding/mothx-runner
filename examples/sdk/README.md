# mothx-runner Go SDK example

For a trusted parent hosting jobs over a private Linux stdio connection or reusing a session-resident Runner across isolated connections, see [exec-server v1](../exec-server/README.md). Both use the same SDK and neither starts a shared shell.

`runner.SDKJobCapabilities()` and `doctor --json` (`sdkJobs`) describe the embedded SDK, not a remote service or an interactive CLI. For `command` and `process` scopes, supply `Request.Stdin`, `Stdout` and `Stderr` at launch, then use `Task.Start` and the returned Job's `Wait` or `Kill`. No PTY is allocated. The persistent `session` shell uses synchronous `Task.Run`. Check backend availability separately and use the actual result for enforcement, gaps and process-tree containment.

With an enforcing backend, commands in the same task share a writable private cache until the task is deleted. The runner sets `XDG_CACHE_HOME` plus tool-specific cache locations for Go builds, npm, Yarn, Corepack, Bun, pip, uv, Poetry, ccache, sccache, Clang, Zig and NuGet HTTP. It does not grant writes to the host cache, replace `HOME`, or move toolchain and dependency stores such as `GOMODCACHE` and `CARGO_HOME`. Task and request environment values override the defaults; masked variables are still removed. Use `Task.Close(true)` after waiting for jobs to reclaim task state. `RunOnce` uses a fresh cache for each call.

Run the example from the repository root:

```sh
# one command in a writable workspace
go run ./examples/sdk -root /var/tmp -cmd 'echo hello; pwd'

# a persistent POSIX shell: cwd and exports survive across Task.Run calls
go run ./examples/sdk -root /var/tmp -scope session \
  -cmd 'cd /var/tmp; export SDK_DEMO=yes' \
  -cmd2 'pwd; echo ${SDK_DEMO:-unset}'

# virtual file commands (opt-in)
go run ./examples/sdk -root /var/tmp \
  -virtual-write /var/tmp/sdk-virtual.txt -data 'hello' \
  -virtual-read /var/tmp/sdk-virtual.txt

# credential masking (opt-in; default is readable + read-only)
go run ./examples/sdk -root /var/tmp \
  -credential-mask "$HOME/.ssh" -cmd 'cat ~/.ssh/config'

# macOS only: opt-in deny-default profile
go run ./examples/sdk -root /var/tmp -profile deny-default -cmd 'read x; echo ok'
```

## Minimal embedding

```go
r, err := runner.New(runner.Options{})
if err != nil { return err }

task, err := r.Task("task-1", runner.Policy{
    WorkspaceRoots: []string{"/path/to/workspace"},
    Mode:           runner.ModeStandard,
})
if err != nil { return err }
defer task.Close(true) // remove the task directory and scratch space

res, err := task.Run(ctx, runner.Request{
    Command: "go test ./...",
    Limits:  runner.Limits{Timeout: 2 * time.Minute},
})
if err != nil { return err }
// res.ExitCode is the command's exit code; the error is runner-failure only.
if res.Denied {
    // the boundary refused the operation; res.DenialMarker is the stable marker
}
```

## Scope

```go
// command (default): one shell per command, all descendants inherit it.
task, _ := r.Task("t", runner.Policy{WorkspaceRoots: []string{root}, Mode: runner.ModeStandard})

// session: the same Task object keeps one POSIX shell alive. cwd/export persist.
task, _ = r.Task("t-session", runner.Policy{
    WorkspaceRoots: []string{root},
    Mode:           runner.ModeStandard,
    Scope:          runner.ScopeSession,
})
task.Run(ctx, runner.Request{Command: "cd /tmp; export X=1"})
task.Run(ctx, runner.Request{Command: "echo $X"}) // 1

// process: a launcher scope for a long-lived process tree started through runner.
task, _ = r.Task("t-process", runner.Policy{
    WorkspaceRoots: []string{root},
    Mode:           runner.ModeStandard,
    Scope:          runner.ScopeProcess,
})
task.Run(ctx, runner.Request{Argv: []string{"/path/to/agent", "--flag"}})
```

`ScopeSession` is SDK-only: the shell lives in this process, so a CLI invocation
(one process per command) or a `RunOnce` call cannot keep it. Background jobs and
escalation are rejected in session scope; deny entries are fixed at session start
and reported as `session-deny-stale`.

## Virtual file commands

```go
task, _ := r.Task("t", runner.Policy{
    WorkspaceRoots:  []string{root},
    Mode:            runner.ModeStandard,
    VirtualCommands: true,
})
res, _ := task.VirtualWrite(ctx, filepath.Join(root, "file.txt"), []byte("data"))
vr, _ := task.VirtualRead(ctx, filepath.Join(root, "file.txt"))
```

POSIX + `scope=command` only. Reads are unrestricted by contract but mask /
credentialMask entries still apply; writes obey the full write scope. Single
read is capped at 64 MiB. There is no third execution path: each call becomes a
normal `Request` through `ConfinedArgv`.

## Credential masking and profile

```go
task, _ := r.Task("t", runner.Policy{
    WorkspaceRoots:     []string{root},
    Mode:               runner.ModeStandard,
    CredentialMask:     []string{"/home/me/.ssh"},
    CredentialMaskEnv:  []string{"AWS_SECRET_ACCESS_KEY"},
    Profile:            runner.ProfileDenyDefault, // macOS Seatbelt only
})
```

Credential masking is opt-in and default-off. `deny-default` is opt-in and
fail-closed where no backend supports it (Linux only supports `write-scope`).
Session scope with `deny-default` works on macOS.

## Async job

```go
job, err := task.Start(ctx, runner.Request{Command: "sleep 30"})
if err != nil { return err }
fmt.Println("pid", job.PID())
select {
case <-job.Done():
case <-time.After(5 * time.Second):
    job.Kill()
}
res := job.Wait()
```

Async jobs are not available in `scope=session`.

## Escalation and audit

```go
r, _ := runner.New(runner.Options{
    Approver: runner.ApproverFunc(func(ctx context.Context, req runner.EscalationRequest) (bool, error) {
        // Ask the real approval layer. Denial is terminal for the command.
        return askUser(req.Justification)
    }),
    Auditor: runner.AuditorFunc(func(rec runner.AuditRecord) {
        log.Printf("task=%s backend=%s scope=%s exit=%d denied=%v",
            rec.TaskID, rec.Backend, rec.Scope, rec.ExitCode, rec.Denied)
    }),
})

grant, err := task.RequestEscalation(ctx, command, runner.ModeNone, "needs network tools")
if err != nil { return err }
res, err := task.RunEscalated(ctx, grant, runner.Request{Command: command})
```

`Auditor` records keys, not environment values. `AuditRecord` is a public alias;
no callers import internal packages.
