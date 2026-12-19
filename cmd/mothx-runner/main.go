// Command mothx-runner is the CLI shell around the runner SDK.
//
// It exists so that agents written in other languages can confine a command
// without implementing Go bindings: the request and the result are JSON, and
// the semantics are exactly the SDK's.
//
// Exit codes:
//
//	0   the runner completed; the command's own exit code is in the result
//	1   selftest reported failures
//	2   usage error
//	125 the runner itself failed (bad request, policy error, launch failure)
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/startvibecoding/mothx-runner/internal/audit"
	"github.com/startvibecoding/mothx-runner/internal/shim"
	"github.com/startvibecoding/mothx-runner/runner"
)

const (
	exitOK          = 0
	exitSelftest    = 1
	exitUsage       = 2
	exitRunnerError = 125
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return exitUsage
	}

	switch args[0] {
	case "exec":
		return cmdExec(args[1:], stdin, stdout, stderr)
	case "exec-server":
		return runner.RunExecServerCLI(context.Background(), args[1:], stdin, stdout, stderr)
	case "doctor":
		return cmdDoctor(args[1:], stdout, stderr)
	case "selftest":
		return cmdSelftest(args[1:], stdout, stderr)
	case "shim":
		return cmdShim(args[1:], stderr)
	case "version":
		fmt.Fprintln(stdout, versionString())
		return exitOK
	case "help", "-h", "--help":
		usage(stdout)
		return exitOK
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n", args[0])
		usage(stderr)
		return exitUsage
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `mothx-runner confines a command to a declared blast radius and runs it.

Usage:
  mothx-runner exec-server --workspace ABS --run-id ID [--mode standard|strict] [--state-dir DIR] [--bound]
  mothx-runner exec-server --resident --workspace ABS --state-dir DIR (Linux, private control socket on stdin)
  mothx-runner exec-server [--resident] --ssh-target USER@HOST --workspace ABS (Linux, fixed SSH subsystem)
  mothx-runner exec      --request <file|-> [--task-id ID] [--reset] [--format json|text] [--audit FILE]
  mothx-runner doctor    [--format json|text] [--helper PATH] [--sweep 72h]
  mothx-runner selftest  [--format json|text] [--helper PATH]
  mothx-runner version

Common flags:
  --state-dir <dir>   where task contexts live (default: user cache directory)

exec reads a JSON request from a file or stdin:

  {
    "policy":   {"workspaceRoots": ["/path"], "mode": "standard"},
    "command":  "go test ./...",
    "limits":   {"timeout": "30s", "maxOutput": 1048576, "maxOpenFiles": 256},
    "escalation": {"mode": "none", "justification": "...", "approved": false}
  }

The command's exit code is reported in the result; the process exit code only
says whether the runner itself worked.

scope=session is SDK-only: the CLI runs one process per command and cannot
keep a persistent shell alive between invocations.

Virtual file commands need --task-id and "policy": {"virtualCommands": true}:

  {"policy": {"workspaceRoots": ["/path"], "mode": "standard", "virtualCommands": true},
   "virtual": {"op": "read", "path": "/path/file"}}

  {"policy": {"workspaceRoots": ["/path"], "mode": "standard", "virtualCommands": true},
   "virtual": {"op": "write", "path": "/path/file", "dataBase64": "..."}}
`)
}

// cliRequest is the JSON shape accepted by exec.
type cliRequest struct {
	Policy       runner.Policy     `json:"policy"`
	Command      string            `json:"command,omitempty"`
	Argv         []string          `json:"argv,omitempty"`
	Shell        string            `json:"shell,omitempty"`
	RequirePOSIX bool              `json:"requirePosix,omitempty"`
	WorkDir      string            `json:"workDir,omitempty"`
	Env          map[string]string `json:"env,omitempty"`
	// Limits mirrors the SDK's Request.Limits.
	Limits *cliLimits `json:"limits,omitempty"`
	// Escalation asks for a strictly wider mode for this one command. The
	// caller is the approval layer here, so it states the decision itself.
	Escalation *cliEscalation `json:"escalation,omitempty"`
	// Virtual is the opt-in structured read/write. It needs --task-id and a
	// policy with virtualCommands enabled.
	Virtual *cliVirtual `json:"virtual,omitempty"`
}

// cliVirtual is a virtual file command.
type cliVirtual struct {
	Op         string `json:"op"` // read or write
	Path       string `json:"path"`
	Data       string `json:"data,omitempty"`
	DataBase64 string `json:"dataBase64,omitempty"`
}

// cliLimits bounds one command. Durations are strings so that a request stays
// readable ("30s" instead of a nanosecond count).
type cliLimits struct {
	Timeout      string `json:"timeout,omitempty"`
	MaxOutput    int64  `json:"maxOutput,omitempty"`
	MaxProcs     int    `json:"maxProcs,omitempty"`
	MaxOpenFiles int    `json:"maxOpenFiles,omitempty"`
	MaxFileSize  int64  `json:"maxFileSize,omitempty"`
	CPUTime      string `json:"cpuTime,omitempty"`
	MaxMemory    int64  `json:"maxMemory,omitempty"`
}

// cliEscalation is an escalation request plus the caller's decision.
type cliEscalation struct {
	Mode          string `json:"mode"`
	Justification string `json:"justification"`
	Approved      bool   `json:"approved"`
}

func cmdExec(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("exec", flag.ContinueOnError)
	fs.SetOutput(stderr)
	requestPath := fs.String("request", "-", "request file, or - for stdin")
	taskID := fs.String("task-id", "", "task context to use; empty runs a throwaway task")
	reset := fs.Bool("reset", false, "delete the task context before running (use when the policy changed)")
	format := fs.String("format", "json", "output format: json or text")
	stateDir := fs.String("state-dir", "", "state directory for task contexts")
	auditPath := fs.String("audit", "", "append one JSON audit record per command to this file")
	helperPath := fs.String("helper", "", "path to the mothx-runner binary used for process limits")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}

	req, err := readRequest(*requestPath, stdin)
	if err != nil {
		fmt.Fprintf(stderr, "mothx-runner: %v\n", err)
		return exitRunnerError
	}
	if req.Policy.Scope == runner.ScopeSession {
		fmt.Fprintln(stderr, "mothx-runner: scope=session requires the SDK; the CLI starts one process per command and cannot keep a shell alive")
		return exitUsage
	}

	limits, err := buildLimits(req.Limits)
	if err != nil {
		fmt.Fprintf(stderr, "mothx-runner: %v\n", err)
		return exitRunnerError
	}

	options := runner.Options{StateDir: *stateDir, HelperPath: *helperPath}
	if *auditPath != "" {
		file, err := os.OpenFile(*auditPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			fmt.Fprintf(stderr, "mothx-runner: open audit file: %v\n", err)
			return exitRunnerError
		}
		defer file.Close()
		options.Auditor = audit.NewJSONL(file)
	}
	if req.Escalation != nil {
		approved := req.Escalation.Approved
		options.Approver = runner.ApproverFunc(func(context.Context, runner.EscalationRequest) (bool, error) {
			return approved, nil
		})
	}

	r, err := runner.New(options)
	if err != nil {
		fmt.Fprintf(stderr, "mothx-runner: %v\n", err)
		return exitRunnerError
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	sdkReq := runner.Request{
		Command:      req.Command,
		Argv:         req.Argv,
		Shell:        req.Shell,
		RequirePOSIX: req.RequirePOSIX,
		WorkDir:      req.WorkDir,
		Env:          req.Env,
		Limits:       limits,
	}

	if *reset && *taskID != "" {
		if err := r.DeleteTask(*taskID); err != nil {
			fmt.Fprintf(stderr, "mothx-runner: %v\n", err)
			return exitRunnerError
		}
	}

	if req.Virtual != nil {
		if req.Command != "" || len(req.Argv) > 0 {
			fmt.Fprintln(stderr, "mothx-runner: virtual commands cannot be combined with command/argv")
			return exitUsage
		}
		if *taskID == "" {
			fmt.Fprintln(stderr, "mothx-runner: virtual commands need --task-id")
			return exitUsage
		}
		task, err := r.Task(*taskID, req.Policy)
		if err != nil {
			fmt.Fprintf(stderr, "mothx-runner: %v\n", err)
			return exitRunnerError
		}
		switch req.Virtual.Op {
		case "read":
			vr, err := task.VirtualRead(ctx, req.Virtual.Path)
			if err != nil {
				fmt.Fprintf(stderr, "mothx-runner: %v\n", err)
				return exitRunnerError
			}
			if err := writeVirtualResult(stdout, *format, vr); err != nil {
				fmt.Fprintf(stderr, "mothx-runner: %v\n", err)
				return exitRunnerError
			}
			if vr.Result.ExitCode != 0 {
				return exitOK
			}
			return exitOK
		case "write":
			data := []byte(req.Virtual.Data)
			if req.Virtual.DataBase64 != "" {
				data, err = base64.StdEncoding.DecodeString(req.Virtual.DataBase64)
				if err != nil {
					fmt.Fprintf(stderr, "mothx-runner: invalid dataBase64: %v\n", err)
					return exitUsage
				}
			}
			res, err := task.VirtualWrite(ctx, req.Virtual.Path, data)
			if err != nil {
				fmt.Fprintf(stderr, "mothx-runner: %v\n", err)
				return exitRunnerError
			}
			if err := writeResult(stdout, *format, res); err != nil {
				fmt.Fprintf(stderr, "mothx-runner: %v\n", err)
				return exitRunnerError
			}
			return exitOK
		default:
			fmt.Fprintf(stderr, "mothx-runner: unknown virtual op %q (want read or write)\n", req.Virtual.Op)
			return exitUsage
		}
	}

	var result *runner.Result
	switch {
	case req.Escalation != nil:
		if *taskID == "" {
			fmt.Fprintln(stderr, "mothx-runner: escalation needs --task-id so that a rejection can be recorded")
			return exitRunnerError
		}
		var task *runner.Task
		task, err = r.Task(*taskID, req.Policy)
		if err == nil {
			var grant *runner.Escalation
			grant, err = task.RequestEscalation(ctx, req.Command, runner.Mode(req.Escalation.Mode), req.Escalation.Justification)
			if err == nil {
				result, err = task.RunEscalated(ctx, grant, sdkReq)
			}
		}
	case *taskID == "":
		result, err = r.RunOnce(ctx, req.Policy, sdkReq)
	default:
		var task *runner.Task
		task, err = r.Task(*taskID, req.Policy)
		if err == nil {
			result, err = task.Run(ctx, sdkReq)
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "mothx-runner: %v\n", err)
		return exitRunnerError
	}

	if err := writeResult(stdout, *format, result); err != nil {
		fmt.Fprintf(stderr, "mothx-runner: %v\n", err)
		return exitRunnerError
	}
	return exitOK
}

func cmdDoctor(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "text", "output format: json or text")
	stateDir := fs.String("state-dir", "", "state directory for task contexts")
	helperPath := fs.String("helper", "", "path to the mothx-runner binary used for process limits and landlock")
	sweep := fs.String("sweep", "", "remove task contexts older than this duration before reporting (e.g. 72h)")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}

	r, err := runner.New(runner.Options{StateDir: *stateDir, HelperPath: *helperPath})
	if err != nil {
		fmt.Fprintf(stderr, "mothx-runner: %v\n", err)
		return exitRunnerError
	}
	if *sweep != "" {
		age, err := time.ParseDuration(*sweep)
		if err != nil {
			fmt.Fprintf(stderr, "mothx-runner: invalid sweep age %q: %v\n", *sweep, err)
			return exitRunnerError
		}
		removed, err := r.SweepTasks(age)
		if err != nil {
			fmt.Fprintf(stderr, "mothx-runner: sweep: %v\n", err)
			return exitRunnerError
		}
		fmt.Fprintf(stderr, "swept %d task(s) older than %s\n", removed, age)
	}
	report, err := r.Doctor(context.Background())
	if err != nil {
		fmt.Fprintf(stderr, "mothx-runner: %v\n", err)
		return exitRunnerError
	}

	switch *format {
	case "json":
		if err := writeJSON(stdout, report); err != nil {
			fmt.Fprintf(stderr, "mothx-runner: %v\n", err)
			return exitRunnerError
		}
	default:
		writeDoctorText(stdout, report)
	}
	return exitOK
}

func cmdSelftest(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("selftest", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "text", "output format: json or text")
	stateDir := fs.String("state-dir", "", "state directory for task contexts")
	helperPath := fs.String("helper", "", "path to the mothx-runner binary used for process limits and landlock")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}

	r, err := runner.New(runner.Options{StateDir: *stateDir, HelperPath: *helperPath})
	if err != nil {
		fmt.Fprintf(stderr, "mothx-runner: %v\n", err)
		return exitRunnerError
	}
	report, err := r.Selftest(context.Background())
	if err != nil {
		fmt.Fprintf(stderr, "mothx-runner: %v\n", err)
		return exitRunnerError
	}

	switch *format {
	case "json":
		if err := writeJSON(stdout, report); err != nil {
			fmt.Fprintf(stderr, "mothx-runner: %v\n", err)
			return exitRunnerError
		}
	default:
		writeSelftestText(stdout, report)
	}
	if report.Failed > 0 {
		return exitSelftest
	}
	return exitOK
}

// cmdShim applies the process limits carried in the environment and then
// becomes the target command.
//
// It is addressed as "mothx-runner shim -- <target...>" and is not meant to
// be called by hand: the runner wraps the confined argv with it when the
// request asks for resource limits.
func cmdShim(args []string, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "--" || len(args) < 2 {
		fmt.Fprintln(stderr, "mothx-runner/shim: usage: mothx-runner shim -- <command> [args...]")
		return exitRunnerError
	}
	target := args[1:]

	spec, err := shim.SpecFromEnv()
	if err != nil {
		fmt.Fprintf(stderr, "mothx-runner/shim: %v\n", err)
		return exitRunnerError
	}
	code, err := shim.Run(spec, target, shim.CleanEnv(os.Environ()))
	if err != nil {
		fmt.Fprintf(stderr, "mothx-runner/shim: %v\n", err)
		return exitRunnerError
	}
	// On Unix Run never returns on success; on Windows it returns the target's
	// exit code after waiting for the Job Object to drain.
	return code
}

func buildLimits(in *cliLimits) (runner.Limits, error) {
	var limits runner.Limits
	if in == nil {
		return limits, nil
	}
	limits.MaxOutput = in.MaxOutput
	limits.MaxProcs = in.MaxProcs
	limits.MaxOpenFiles = in.MaxOpenFiles
	limits.MaxFileSize = in.MaxFileSize
	limits.MaxMemory = in.MaxMemory

	if in.Timeout != "" {
		timeout, err := time.ParseDuration(in.Timeout)
		if err != nil {
			return limits, fmt.Errorf("invalid limits.timeout %q: %w", in.Timeout, err)
		}
		limits.Timeout = timeout
	}
	if in.CPUTime != "" {
		cpu, err := time.ParseDuration(in.CPUTime)
		if err != nil {
			return limits, fmt.Errorf("invalid limits.cpuTime %q: %w", in.CPUTime, err)
		}
		limits.CPUTime = cpu
	}
	return limits, nil
}

func readRequest(path string, stdin io.Reader) (*cliRequest, error) {
	var reader io.Reader
	switch path {
	case "-":
		reader = stdin
	case "":
		return nil, errors.New("--request is required")
	default:
		file, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("open request: %w", err)
		}
		defer file.Close()
		reader = file
	}

	var req cliRequest
	decoder := json.NewDecoder(reader)
	if err := decoder.Decode(&req); err != nil {
		return nil, fmt.Errorf("parse request: %w", err)
	}
	if len(req.Policy.WorkspaceRoots) == 0 {
		return nil, errors.New("request policy needs at least one workspace root")
	}
	if req.Command == "" && len(req.Argv) == 0 && req.Virtual == nil {
		return nil, errors.New("request needs a command, an argv or a virtual command")
	}
	return &req, nil
}

// execOutput is the JSON shape of a result.
//
// The SDK keeps stdout and stderr as raw bytes, which Go would encode as
// base64. A CLI consumer wants text, so valid UTF-8 is emitted as a string
// and anything else falls back to an explicit base64 field rather than being
// mangled into replacement characters.
type execOutput struct {
	ExitCode        int                  `json:"exitCode"`
	Signal          int                  `json:"signal,omitempty"`
	Reason          runner.TermReason    `json:"reason"`
	Stdout          string               `json:"stdout"`
	Stderr          string               `json:"stderr"`
	StdoutBase64    string               `json:"stdoutBase64,omitempty"`
	StderrBase64    string               `json:"stderrBase64,omitempty"`
	TruncatedStdout int64                `json:"truncatedStdout,omitempty"`
	TruncatedStderr int64                `json:"truncatedStderr,omitempty"`
	DurationMs      int64                `json:"durationMs"`
	Backend         string               `json:"backend"`
	Mode            runner.Mode          `json:"mode"`
	Scope           runner.Scope         `json:"scope,omitempty"`
	Profile         runner.Profile       `json:"profile,omitempty"`
	Enforcement     runner.Enforcement   `json:"enforcement"`
	EnforcementGaps []string             `json:"enforcementGaps,omitempty"`
	Shell           string               `json:"shell,omitempty"`
	ShellProfile    runner.ShellProfile  `json:"shellProfile,omitempty"`
	WritableRoots   []string             `json:"writableRoots,omitempty"`
	DeniedPaths     []string             `json:"deniedPaths,omitempty"`
	Denied          bool                 `json:"denied,omitempty"`
	DenialMarker    string               `json:"denialMarker,omitempty"`
	LauncherFailed  bool                 `json:"launcherFailed,omitempty"`
	TreeKilled      bool                 `json:"treeKilled"`
	AppliedLimits   []string             `json:"appliedLimits,omitempty"`
	Degradations    []runner.Degradation `json:"degradations,omitempty"`
	Violations      []runner.Violation   `json:"violations,omitempty"`
	Data            string               `json:"data,omitempty"`
	DataBase64      string               `json:"dataBase64,omitempty"`
	Network         string               `json:"network"`
	TaskID          string               `json:"taskId,omitempty"`
	LaunchError     string               `json:"launchError,omitempty"`
	Attribution     string               `json:"attribution,omitempty"`
}

func newExecOutput(result *runner.Result) execOutput {
	out := execOutput{
		ExitCode:        result.ExitCode,
		Signal:          result.Signal,
		Reason:          result.Reason,
		TruncatedStdout: result.TruncatedStdout,
		TruncatedStderr: result.TruncatedStderr,
		DurationMs:      result.Duration.Milliseconds(),
		Backend:         result.Backend,
		Mode:            result.Mode,
		Scope:           result.Scope,
		Profile:         result.Profile,
		Enforcement:     result.Enforcement,
		EnforcementGaps: result.EnforcementGaps,
		Shell:           result.Shell,
		ShellProfile:    result.ShellProfile,
		WritableRoots:   result.WritableRoots,
		DeniedPaths:     result.DeniedPaths,
		Denied:          result.Denied,
		DenialMarker:    result.DenialMarker,
		LauncherFailed:  result.LauncherFailed,
		TreeKilled:      result.TreeKilled,
		AppliedLimits:   result.AppliedLimits,
		Degradations:    result.Degradations,
		Violations:      result.Violations,
		Network:         result.Network,
		TaskID:          result.TaskID,
		LaunchError:     result.LaunchError,
		Attribution:     result.Attribution,
	}
	if utf8.Valid(result.Stdout) {
		out.Stdout = string(result.Stdout)
	} else {
		out.StdoutBase64 = base64.StdEncoding.EncodeToString(result.Stdout)
	}
	if utf8.Valid(result.Stderr) {
		out.Stderr = string(result.Stderr)
	} else {
		out.StderrBase64 = base64.StdEncoding.EncodeToString(result.Stderr)
	}
	return out
}

func writeVirtualResult(w io.Writer, format string, vr *runner.VirtualResult) error {
	out := newExecOutput(vr.Result)
	if utf8.Valid(vr.Data) {
		out.Data = string(vr.Data)
	} else {
		out.DataBase64 = base64.StdEncoding.EncodeToString(vr.Data)
	}
	if format == "text" {
		writeResultText(w, vr.Result)
		if out.Data != "" {
			fmt.Fprintf(w, "\n--- data ---\n%s\n", out.Data)
		} else {
			fmt.Fprintf(w, "\n--- data (base64) ---\n%s\n", out.DataBase64)
		}
		return nil
	}
	return writeJSON(w, out)
}

func writeResult(w io.Writer, format string, result *runner.Result) error {
	if format == "text" {
		writeResultText(w, result)
		return nil
	}
	return writeJSON(w, newExecOutput(result))
}

func writeJSON(w io.Writer, value any) error {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(value)
}

func writeResultText(w io.Writer, result *runner.Result) {
	fmt.Fprintf(w, "backend:     %s\n", result.Backend)
	fmt.Fprintf(w, "mode:        %s\n", result.Mode)
	fmt.Fprintf(w, "enforcement: %s\n", result.Enforcement)
	if len(result.EnforcementGaps) > 0 {
		fmt.Fprintf(w, "gaps:        %s\n", strings.Join(result.EnforcementGaps, ", "))
	}
	fmt.Fprintf(w, "shell:       %s\n", result.Shell)
	fmt.Fprintf(w, "network:     %s\n", result.Network)
	fmt.Fprintf(w, "reason:      %s\n", result.Reason)
	fmt.Fprintf(w, "exit code:   %d\n", result.ExitCode)
	if result.Denied {
		fmt.Fprintln(w, "denied:      yes (a boundary denial was recognised)")
	}
	fmt.Fprintf(w, "duration:    %s\n", result.Duration.Round(time.Millisecond))
	if result.TruncatedStdout > 0 || result.TruncatedStderr > 0 {
		fmt.Fprintf(w, "truncated:   stdout %d bytes, stderr %d bytes\n", result.TruncatedStdout, result.TruncatedStderr)
	}
	for _, degradation := range result.Degradations {
		fmt.Fprintf(w, "degraded:    [%s] %s\n", degradation.Severity, degradation.Reason)
	}
	fmt.Fprintf(w, "\n--- stdout ---\n%s\n--- stderr ---\n%s\n", result.Stdout, result.Stderr)
}

func writeDoctorText(w io.Writer, report *runner.DoctorReport) {
	fmt.Fprintf(w, "goos:      %s\n", report.GOOS)
	fmt.Fprintf(w, "state dir: %s\n\n", report.StateDir)
	jobs := report.SDKJobs
	fmt.Fprintf(w, "SDK jobs: scopes=%v stdin-pipe=%v stream-output=%v separate-stderr=%v wait=%v cancel=%v pty=%v\n\n",
		jobs.Scopes, jobs.StdinPipe, jobs.StreamOutput, jobs.SeparateStderr, jobs.Wait, jobs.Cancel, jobs.PTY)

	fmt.Fprintln(w, "backends:")
	for _, backend := range report.Backends {
		status := "available"
		if !backend.Available {
			status = "unavailable: " + backend.ProbeError
		}
		fmt.Fprintf(w, "  %-14s %s\n", backend.Name, status)
		fmt.Fprintf(w, "  %-14s caps: write-scope=%v deny=%v deny-exec=%v deny-default=%v proc-tree=%v\n",
			"", backend.Caps.WriteScope, backend.Caps.DenyEntries, backend.Caps.DenyExec, backend.Caps.DenyDefault, backend.Caps.ProcTree)
	}

	fmt.Fprintln(w, "\nshell candidates:")
	for _, candidate := range report.ShellCandidates {
		status := "ok"
		if !candidate.Available {
			status = "unusable: " + candidate.Error
		}
		fmt.Fprintf(w, "  %-40s %-12s %s\n", candidate.Candidate, candidate.Family, status)
	}
	if report.SelectedShell != "" {
		fmt.Fprintf(w, "\nselected shell: %s\n", report.SelectedShell)
	}

	if len(report.Tasks) > 0 {
		fmt.Fprintf(w, "\ntasks: %s\n", strings.Join(report.Tasks, ", "))
	}
	fmt.Fprintf(w, "task state on disk: %d bytes\n", report.ResidualBytes)

	if len(report.Notes) > 0 {
		fmt.Fprintln(w, "\nnotes:")
		for _, note := range report.Notes {
			fmt.Fprintf(w, "  - %s\n", note)
		}
	}
}

func writeSelftestText(w io.Writer, report *runner.SelftestReport) {
	fmt.Fprintf(w, "backend: %s (%s)\n\n", report.Backend, report.Enforcement)
	for _, c := range report.Cases {
		line := fmt.Sprintf("  %-4s %-24s", strings.ToUpper(c.Status), c.Name)
		if c.Detail != "" {
			line += " " + c.Detail
		}
		fmt.Fprintln(w, line)
	}
	fmt.Fprintf(w, "\npassed %d, failed %d, skipped %d\n", report.Passed, report.Failed, report.Skipped)
}

func versionString() string {
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return "mothx-runner " + info.Main.Version
	}
	return "mothx-runner (development build)"
}
