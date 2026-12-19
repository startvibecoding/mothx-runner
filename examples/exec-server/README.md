# exec-server v1

By default, a trusted parent owns one Linux child, one private stdio connection and one Run. The child uses a private SDK Task and one Job per command. Runner provides no listener, reattachment or shared shell. An optional SSH subsystem can carry stdio as described below. Do not give the protocol pipes to the model, a workspace process or another client. The parent must approve each operation before sending it. Never use a workspace-provided Runner.

## Embed in a Go host

A Linux host can ship a single executable. Pass the arguments **after** the `exec-server` subcommand, without rewriting or parsing them in the host:

```go
code := runner.RunExecServerCLI(ctx, args, os.Stdin, os.Stdout, os.Stderr)
```

Return that exit code (0 success, 2 invalid usage, 125 server failure). This entry point handles process signals. Keep stdout exclusively for protocol frames and pass the original stdin file for resident control sockets. Use the same flags and SSH subsystem names shown below. No standalone Runner is needed for bwrap hosting.

## Handshake only

Run from a non-root workspace disjoint from the Runner state directory. Use an installed executable with bwrap available:

```sh
printf '%s\n' '{"version":1,"op":"hello","id":"hello","runId":"demo"}' |
  mothx-runner exec-server --workspace "$(pwd -P)" --run-id demo
```

This sends no command. EOF cancels all jobs, waits for them and removes the Task. For real use keep stdin open, read each response before sending the next request, then close stdin and wait for the process. Do not assume cleanup after a hard crash. CLI usage errors exit 2; Runner failures exit 125. Normal EOF exits 0 independent of job exit codes.

- The parent fixes `--workspace` (existing canonical absolute directory), `--run-id` and `--mode standard|strict` (default standard). Optional `--state-dir` selects private storage. Command scope, clean environment, Git protection and required enforcement are fixed. No environment overrides, extra write roots, escalation or native fallback. Network access is **not isolated**. This is not a confidentiality boundary or a substitute for an application's credential masks.
- UTF-8 JSON, one object per LF-terminated line, at most 65536 bytes including LF. Extra fields, duplicate keys and nulls are rejected. Incomplete or oversized frames, or a response blocked for 5 seconds, end the connection. IDs (`runId`, `id`, `callId`) match `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`. The response echoes `version:1` and `id` with `result` or a string `error`. Invalid frames may have an empty ID.
- Check `hello` before sending work: `instance`, `runId`, `workspace`, `target:local`, `platform:linux`, `backend`, `mode`, `failMode:require`, `scope:command`, `protectGit:true`, `network:not-isolated`, `stdinPipe` (standard only), `separateStderr:true`, `pty:false` and limits. A successful probe is not proof that a particular command will start.

## Bound local profile (opt-in)

With `--bound`, the trusted parent must first send a single startup record within 10 seconds, then send the usual hello. The startup frame uses the same 64 KiB limit. It is the compact Go `encoding/json.Marshal` representation of the following fields in this order, including all fields, followed by LF. The example uses a placeholder owner digest and a minimal test environment:

```json
{"version":1,"runId":"demo","workspace":"/work","owner":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","shell":"/bin/bash","credentialMask":["/work/private"],"envAllow":["PATH"],"parentEnv":["PATH=/usr/bin:/bin"],"env":{}}
```

The Run and workspace must match startup flags. Only standard mode is accepted. The parent supplies an opaque SHA-256 owner digest for the Agent and approval policy, an absolute system sh/bash/zsh under `/bin` or `/usr/bin`, a nonempty absolute mask list, an allowlist, filtered parent entries and fixed per-command overrides. The helper process environment is separate. Startup data may contain private values: never log it, persist it or pass it on the command line. Runner applies the masks and SDK environment rules, passes overrides to the job only, and uses the selected shell with `-c`. No per-command changes to the profile are allowed.

Verify `hello.result.binding` equals the lowercase SHA-256 hex digest of the exact startup bytes **excluding** LF. Send it as `binding` on every subsequent request, including reads and cancellation. Mismatches return `wrong_binding`. This is a consistency check on a private connection, not authentication. Never retry an unbound connection if negotiation fails. Without `--bound` the original protocol remains unchanged.

## Readiness checks (experimental)

A trusted Go host calling `ServeBoundExec` on local, on-demand Linux bwrap in standard mode can set `ExecServerOptions.Readiness`. Set `ExecReadiness.HostIdentity` to a pre-agreed 64-character lowercase hex digest and provide a fixed `Docker` or `Podman` callback for each allowed service. Callbacks must honor context cancellation, including a three-second deadline. Ordinary CLI, SSH, resident, and default SDK sessions do not advertise checks.

For a dedicated local CLI connection use `exec-server --bound --managed-readiness` with the usual workspace, state directory and run ID. Only this opt-in reads the managed v2 file next to the trusted executable (real executable path plus `.readiness.json`). The parent must independently load that file with `LoadManagedExecReadiness` and check the identity before sending an approved request. Use an empty `parentEnv` array, no environment allowlist or overrides, and no PTY. The connection accepts hello and one check, not jobs. The flag does not accept an endpoint. Restrict access to the trusted executable and private pipes; this protocol does not authenticate local callers.

Linux hosts can create a fixed probe with `runner.NewUnixReadinessProbe(path, peerUID)`. Use a trusted, canonical absolute socket path outside the workspace, with protected parent directories. Registration checks metadata without connecting. For one service, use `probe.Identity()` as the pinned target digest and `probe.Check` as its callback. For multiple services bind each name and digest into the agreed identity. Never learn the expected identity from `hello`. Socket replacement requires fresh negotiation and approval. UID checks alone cannot distinguish processes running as the same user.

The probe requires `openat2`, `/proc/self/fd` and `SO_PEERCRED`. It issues a single `GET /_ping` with `Connection: close`, without credentials, redirects, proxies or retries. Replies must close within three seconds, fit in 8 KiB including headers, and have at most 64 body bytes. Only HTTP 200 with exactly `OK` is ready. Tested against simulated Unix sockets only. No endpoint is discovered automatically.

Before asking for approval, match `hello.result.services.hostIdentity` against the expected target and intersect `services.queries` with the trusted allowlist (`docker.readiness.v1`, `podman.readiness.v1`). A missing declaration grants nothing. The parent owns one-time approval and replay protection across connections. After approval send `op: "readiness.v1"` with the ordinary `version`, `runId`, `instance`, `binding`, `id`, `callId`, plus `hostIdentity` and `service` (`docker` or `podman`). No command, endpoint, or caller-supplied timeout is accepted.

Keep input open until the reply. The only result field is `status`: `ready`, `unreachable`, `access-denied`, or `unknown`. Cancellation or timeout disables further checks on that connection. A callback must stop promptly: Runner can stop waiting but cannot forcibly stop Go code. Do not retry after an error, disconnect, or ambiguous reply, including on another connection.

### Trusted target file (Linux SDK, v0.0.4)

For managed services use `runner.LoadExecReadiness(configPath, workspace)` to populate `ExecServerOptions.Readiness`. The trusted parent independently loads the expected `HostIdentity` before approval. The child loads the profile again for each bound connection. Never take the path or identity from the request, repository, or a model. The raw probe alone does not bind a process lifetime.

The service manager must write a private, single-link regular file (0600, at most 4096 bytes) outside the workspace. Use the field order below with Go JSON encoding; whitespace is allowed. Specify `docker`, `podman`, or both in that order. The sample values are placeholders.

```json
{"version":1,"docker":{"socket":"/run/example/engine.sock","uid":1000,"pid":1234,"instance":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}
```

Use canonical absolute paths. The file, socket and their ancestors must belong to root or the host user. Directories must not allow group or other writes; root-owned sticky shared ancestors are allowed only above the immediate parent. Keep the socket outside every writable workspace. The host must see the peer's PID namespace and Linux procfs.

Revoke the file before stopping or reloading the service. Publish a fresh file atomically after startup with the listener PID, UID and a new random 32-byte instance ID encoded as lowercase hex. The binding also covers boot ID, process start time, workspace, file and socket identities. Changes require fresh negotiation and approval. A supervisor retaining a listener across worker restarts must rotate the instance explicitly; do not enable this integration without that guarantee. A changed or missing managed target fails closed, even if the raw probe would report `unreachable`.

### Managed publication (Linux SDK, v0.0.5)

Use `runner.LoadManagedExecReadiness(configPath, workspace)` for both the trusted parent and the bound child. This entry point rejects manual v1 files. A managed publication pins the workspace, socket and process identities at publication time. Another workspace, a recreated listener or a new service process cannot adopt an existing publication. Revoke and republish after any of these changes.

The supervisor owns the lifecycle; an agent or command must not manage its own permission. After starting a listener, call `runner.PublishExecReadiness(path, workspace, services)` with `runner.ReadinessServices` containing a `*runner.ReadinessService` for Docker, Podman, or both. Set `Socket`, `UID` and `PID` to the expected listener values. Publication does not ping a service. The SDK validates the staged file, creates a fresh random instance per service, and atomically installs it only if the destination is absent.

Keep the returned `*runner.ReadinessPublication`. Call `Revoke()` **before** a stop, restart or in-process reload, even when keeping the listening socket. Stop the rotation if revocation fails. After successful revocation, restart the service, publish again and require the parent to obtain a fresh identity and a new approval. A successfully revoked handle can safely be closed again and cannot remove a later publication.

All participating publishers must respect the same directory lock. Treat any publish error (including a non-nil handle with a directory sync error) as an unconfirmed rollout, not permission to serve. Keep the publication handle reachable for the entire service lifetime and do not pass its file descriptor to children. This helper requires local filesystem support for directory locks, directory sync, Linux OFD locks and `renameat2(RENAME_NOREPLACE)`.

Managed publication now writes **v2**. The publisher holds a one-byte OFD write lock on the configuration only after the file and parent directory have synced. Every reader checks the lock; an inactive file alone cannot authorize a query. `Revoke` drops the lock before attempting removal. A crash releases the lock when the last reference to its open file description closes. These checks assume a trusted host and protected files, not hostile processes sharing the publisher's UID. v0.0.4 readers reject v2. Upgrade both trusted readers before switching the publisher. Manual v1 files retain their old semantics without crash protection; never retry a v2 failure as v1.

After a crash, stop automatic rotation and independently confirm the old publisher is gone. Call `runner.InspectStaleReadiness(path, workspace)` on the expected target. It returns a cleanup handle only for a well-formed, private, unlocked v2 file. Explicitly call its `Revoke()` to recheck identity and remove that specific publication. Never remove an unknown file, bypass a failed check, or reuse a previous approval. If directory sync fails, inspect the actual state before proceeding; an error does not mean the directory entry was unchanged.

## Line-oriented PTY (bound local only)

Append `"pty":true` as the final field of the local binding and require `pty:true` in hello. The resident service pins this setting on the first binding. Ordinary pipes are unchanged. To request a fresh 80×24 PTY, send `stdin:true` and `pty:true` in start and check `pty:true` in its receipt. A failed allocation is not permission to fall back. This does not change SDK or SSH capabilities.

Read merged output via stdout. Treat all terminal output as untrusted and neutralize control characters before display. Echo starts disabled but may be enabled by the program. Approve opening and each write independently. Send one printable UTF-8 line ending in LF, at most 2048 bytes including LF. No EOF, control keys, resizing or controlling terminal guarantee. Cancel to stop a waiting job.

## Session-resident service (Linux, opt-in)

The trusted host may keep one Runner process across connections. Launch `mothx-runner exec-server --resident --workspace ABS --state-dir DIR` with one end of an anonymous Unix `SOCK_SEQPACKET` pair on stdin. Use a private existing state directory (0700) outside the workspace, canonical absolute paths and a minimal environment. This is an embedding interface, not a command to run interactively. Do not combine it with `--bound`, `--run-id` or strict mode. No public listener or reattachment is provided.

For each Run/Agent, make a fresh anonymous Unix stream socket pair. Send one control packet: the 64-character lowercase hex Run digest, one ASCII space and the 64-character lowercase hex digest of the Run/Agent pair, without LF. Pass exactly one stream endpoint as `SCM_RIGHTS`. Close the sent endpoint locally. The inherited control channel, not these identifiers, grants access. Keep all endpoints out of child commands. A malformed packet ends the service.

On the remaining stream use the bound profile above, with the Run digest as `runId`. Require both `resident:true` and the expected binding digest in hello before submitting any command. Each stream gets a separate instance, Task, cache, job handles and deduplication records. The workspace identity is fixed at startup. The first binding pins the mask list and environment allowlist. Changing either is rejected. A duplicate lease, more than 8 active connections or exhaustion of the 4096-identity budget closes the new stream. Attempts over the active limit also consume an identity. Do not retry.

Closing a stream cancels its jobs. Closing the control socket cancels all streams and waits for cleanup; the host must wait for the service to exit and remove its private state directory. A service crash does not authorize a replacement or replay.

## On-demand SSH subsystem (Linux)

Experimental: tested with a simulated transport, not a live SSH deployment. An administrator can register a fixed OpenSSH subsystem for a trusted, dedicated non-root account:

```text
Subsystem mothx-exec-v1 /opt/mothx/bin/mothx-runner exec-server --ssh-target build@lab.example --workspace /srv/app
```

The actual username must match the target. Restrict login, forwarding and other account privileges separately; a subsystem entry alone does not restrict SSH access. Keep the executable, launch environment and paths under administrative control. Require bwrap and an existing canonical workspace whose root `.git` is absent or an ordinary directory. Verify the host key and use noninteractive authentication. Never put commands or client-provided paths on the SSH command line.

Send one compact startup record using the same encoding, deadline and size limit as the bound profile. The exact fields in order are `version` (1), `runId`, `workspace`, `owner` and `sshTarget`. Both digests (Run and owner) are 64 lowercase hex characters. The target and workspace must match the server flags exactly. Verify the usual hello with `target:ssh`, the exact `sshTarget` and workspace, standard mode, no resident service or stdin pipe, and the startup binding digest. Bind every subsequent request to both the instance and digest.

Approve each command for that account, host and workspace. The server fixes the command environment, shell, Git protection and sensitive path masks. No custom cwd, file synchronization or network isolation. A disconnect ends the connection's jobs; if the outcome is uncertain, check remote effects. Never replay commands or fall back to local or unsandboxed execution.

## Session-resident SSH subsystem (Linux)

The same dedicated account, fixed workspace and sandbox constraints apply. Register a separate subsystem:

```text
Subsystem mothx-exec-resident-v1 /opt/mothx/bin/mothx-runner exec-server --resident --ssh-target build@lab.example --workspace /srv/app
```

One authenticated SSH connection owns the service. Serialize requests and responses, including heartbeats. Use LF-terminated frames. A channel ID is a 64-character lowercase hex digest of the Run/Agent identity, not a credential. With `ID` standing for that digest:

- `+ID BINDING` opens a channel using the compact on-demand SSH startup record. `-ID` closes it and cancels its jobs. Expect `ok` or `denied`. Never reuse an ID, even after rejection.
- `=ID JSON` carries one ordinary request. The reply is the ordinary response. Require both `resident:true` and the SSH hello checks above. The 64 KiB limit including LF applies to each inner record. Do not pipeline requests.
- Send `ping` every 15 seconds and require `pong`. EOF, malformed framing or 60 seconds without a complete frame ends the service and cancels all channels.

The service accepts up to 8 simultaneous channels and consumes at most 4096 identities. Each channel has its own state directory, task, cache and job handles. Workspace files are shared. The service is not a detached daemon. Do not reconnect, replay or downgrade after failure. Only simulated transport has been tested.

## One connection

After the handshake, substitute the returned instance for `SERVER` and the returned handle for `JOB`. These are individual requests, not a script to pipe all at once.

```jsonl
{"version":1,"id":"a","runId":"demo","instance":"SERVER","op":"start","callId":"tool-1","command":"cat","stdin":true,"timeoutMs":30000}
{"version":1,"id":"b","runId":"demo","instance":"SERVER","op":"write","callId":"tool-2","handle":"JOB","inputIndex":1,"text":"hello\n","eof":true}
{"version":1,"id":"c","runId":"demo","instance":"SERVER","op":"status","handle":"JOB"}
{"version":1,"id":"d","runId":"demo","instance":"SERVER","op":"read","handle":"JOB","stream":"stdout","cursor":0}
{"version":1,"id":"e","runId":"demo","instance":"SERVER","op":"release","handle":"JOB"}
```

- `start`: runs `/bin/sh` with the given command. Optional `workDir` must be an existing canonical directory within the workspace. Timeout defaults to 45000 ms (also for zero), maximum 600000. Returns `handle` and `inputIndex` (1 if the optional stdin pipe is open, otherwise 0). At most 8 active and 16 retained jobs; release completed jobs before starting more.
- `write`: use the current nonzero `inputIndex`. Supply up to 2048 UTF-8 bytes without NUL, no implicit newline. Empty text requires `eof:true`. Returns `written` bytes and the next `inputIndex`, or 0 after EOF. A failed or timed-out write (2 s) closes input; `delivery_unknown` must not be retried.
- `status`: poll for `done:true`. `inputIndex` is zero at completion. The final `exit` reports `exitCode`, `signal`, `reason`, `durationMs`, `treeKilled`, `backend`, `mode`, `network`, `enforcement`, `enforcementGaps`, `denied`, `launcherFailed`, `truncatedStdout` and `truncatedStderr`. Stream contents are available only via `read`.
- `read`: independent byte cursors for `stdout` and `stderr`, initially 0. Decode `dataBase64` (up to 16 KiB raw) and continue from the returned `cursor`. The CLI retains 1 MiB per stream, split between head and tail. `droppedBytes` reports a gap before this page. Poll until `done` and not `more` on **both** streams.
- `cancel`: takes a handle and requests process-tree cancellation. The returned `done` is a snapshot, not confirmation. Wait for terminal `status`. `release` forgets a finished job, not its deduplication record; active jobs return `job_active`.

Within one instance, each `start` and `write` needs its own unique request ID and tool call ID. An identical repeat returns the original outcome even after release. Changed arguments under the same ID return `request_conflict`; a new ID with an old call ID returns `call_conflict`. At 4096 records, new operations return `record_limit` rather than evicting records. Control operations remain available. Other errors include `unsupported_version`, `invalid_request`, `wrong_run`, `wrong_instance`, `unknown_job`, `workspace_changed`, `job_limit`, `start_failed`, `invalid_read`, `stdin_unavailable`, `stdin_closed` and `stale_input`. A disconnected instance cannot be queried or resumed: report unknown side effects, never resubmit or switch targets.
