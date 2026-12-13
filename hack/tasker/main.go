// Command mothx-tasker is a token-guarded remote task runner used to drive a
// Windows (or any other) host from a development machine while validating the
// mothx-runner sandbox build.
//
// It is deliberately outside the runner's execution path. The design document
// keeps remote execution out of scope (design §2 non-goals); this tool changes
// no runner semantics. It only transports "run this fixed task here and return
// its output" over HTTP, so that a Linux/macOS dev box can exercise the Windows
// binary without a GUI, QEMU forwarding setup, or an interactive shell.
//
// Security posture (see README.md):
//   - a bearer token is mandatory;
//   - the listener defaults to 127.0.0.1;
//   - tasks are a fixed allowlist; arbitrary argv is separately gated behind
//     --allow-exec and is never passed through a shell;
//   - file uploads are confined to <workdir>/bin and validated against path
//     traversal and reserved Windows names;
//   - output is capped and every task has a deadline.
package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const taskerVersion = "0.1.0"

// Exit codes. The remote task's own exit code is never used as the tasker's
// exit code: it is carried inside the result, mirroring mothx-runner's rule.
const (
	exitOK     = 0
	exitTasked = 1   // the run reached the task, but the task exited non-zero
	exitUsage  = 2   // bad command line / bad local input
	exitTasker = 125 // transport, configuration or tasker-internal failure
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return exitUsage
	}

	switch args[0] {
	case "serve":
		return cmdServe(args[1:], stderr)
	case "run":
		return cmdRunClient(args[1:], stdout, stderr)
	case "push":
		return cmdPush(args[1:], stdout, stderr)
	case "health":
		return cmdHealth(args[1:], stdout, stderr)
	case "tasks":
		return cmdTasks(args[1:], stdout, stderr)
	case "version":
		fmt.Fprintln(stdout, taskerVersion)
		return exitOK
	case "help", "-h", "--help":
		usage(stdout)
		return exitOK
	default:
		fmt.Fprintf(stderr, "mothx-tasker: unknown command %q\n\n", args[0])
		usage(stderr)
		return exitUsage
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `mothx-tasker runs sandbox-validation tasks on a remote host.

It is a development tool: it does not change mothx-runner semantics and is not
part of the sandbox execution path.

Usage:
  mothx-tasker serve   --token TOKEN [flags]
  mothx-tasker run     [flags] <task> [-- args...]
  mothx-tasker push    [flags] --file PATH [--name NAME]
  mothx-tasker health  [flags]
  mothx-tasker tasks   [flags]
  mothx-tasker version

Client flags (run / push / health / tasks):
  --server URL       tasker base URL (default $MOTHX_TASKER_SERVER or
                     http://127.0.0.1:8765)
  --token TOKEN      bearer token (default $MOTHX_TASKER_TOKEN)
  --insecure         skip TLS certificate verification (explicit opt-in)
  --http-timeout     HTTP deadline for the whole request (default 30m)

For "run", tasker flags may appear anywhere; everything after "--" is passed
verbatim to the remote task (use it when task arguments look like flags):
  mothx-tasker run doctor --json
  mothx-tasker run gotest -- -race ./...

Tasks served remotely:
  ping               liveness check; returns "pong"
  doctor             <runner> doctor --format json
  selftest           <runner> selftest --format json
  version            <runner> version
  gotest             go test ./... (or the args you pass) in --source
  build              go build ./... (or the args you pass) in --source
  vet                go vet ./... (or the args you pass) in --source
  suite              doctor, selftest, and gotest when --source has go.mod
  exec               arbitrary argv; only when the server runs --allow-exec

Run "mothx-tasker serve -h" for server flags.
`)
}

// defaultWorkdir returns $MOTHX_TASKER_WORKDIR, else a per-user cache
// directory, else the OS temp directory.
func defaultWorkdir() string {
	if v := os.Getenv("MOTHX_TASKER_WORKDIR"); v != "" {
		return v
	}
	if base, err := os.UserCacheDir(); err == nil && base != "" {
		return filepath.Join(base, "mothx-tasker")
	}
	return filepath.Join(os.TempDir(), "mothx-tasker")
}
