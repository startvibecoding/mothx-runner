// Command sdk is a runnable example of the mothx-runner Go SDK.
//
// It demonstrates the supported embedding model: one Runner lives in the
// agent process, a Task carries the blast radius and continuity, and every
// command goes through the same Run/Start path. Session scope additionally
// requires the same *runner.Task object to stay alive between commands.
package main

import (
	"context"
	"encoding/base64"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/startvibecoding/mothx-runner/runner"
)

func main() {
	root := flag.String("root", "", "workspace root (default: current directory)")
	command := flag.String("cmd", "echo hello from the sandbox", "shell command to run")
	command2 := flag.String("cmd2", "", "optional second command (useful with -scope session)")
	taskID := flag.String("task-id", "", "task id (default: a fresh id)")
	scope := flag.String("scope", "command", "command, session or process")
	mode := flag.String("mode", "standard", "strict, standard or none")
	profile := flag.String("profile", "write-scope", "write-scope or deny-default")
	envMode := flag.String("env-mode", "clean", "clean, allowlist or inherit")
	timeout := flag.Duration("timeout", 30*time.Second, "wall-clock timeout for each command")
	credentialMask := flag.String("credential-mask", "", "comma-separated paths to mask (opt-in)")
	credentialMaskEnv := flag.String("credential-mask-env", "", "comma-separated env names to drop (opt-in)")
	virtualRead := flag.String("virtual-read", "", "read this path through the virtual command API")
	virtualWrite := flag.String("virtual-write", "", "write this path through the virtual command API")
	data := flag.String("data", "", "data for -virtual-write")
	dataBase64 := flag.String("data-base64", "", "base64 data for -virtual-write (wins over -data)")
	keep := flag.Bool("keep", false, "keep the task directory after the example")
	flag.Parse()

	if *root == "" {
		cwd, err := os.Getwd()
		if err != nil {
			fatal(err)
		}
		root = &cwd
	}
	if *taskID == "" {
		*taskID = fmt.Sprintf("sdk-example-%d", time.Now().UnixNano())
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	r, err := runner.New(runner.Options{
		// Auditor is optional. The SDK never records environment values.
		Auditor: runner.AuditorFunc(func(rec runner.AuditRecord) {
			fmt.Fprintf(os.Stderr, "[audit] task=%s backend=%s scope=%s exit=%d denied=%v\n",
				rec.TaskID, rec.Backend, rec.Scope, rec.ExitCode, rec.Denied)
		}),
	})
	if err != nil {
		fatal(err)
	}

	p := runner.Policy{
		WorkspaceRoots:    []string{*root},
		Mode:              modeOf(*mode),
		Scope:             scopeOf(*scope),
		Profile:           profileOf(*profile),
		EnvMode:           *envMode,
		CredentialMask:    splitList(*credentialMask),
		CredentialMaskEnv: splitList(*credentialMaskEnv),
		VirtualCommands:   *virtualRead != "" || *virtualWrite != "",
	}
	if p.Mode == "" {
		fatal(fmt.Errorf("invalid -mode %q", *mode))
	}
	if p.Scope == "" {
		fatal(fmt.Errorf("invalid -scope %q", *scope))
	}
	if p.Profile == "" {
		fatal(fmt.Errorf("invalid -profile %q", *profile))
	}

	task, err := r.Task(*taskID, p)
	if err != nil {
		fatal(err)
	}
	defer func() {
		_ = task.Close(!*keep)
	}()

	req := runner.Request{
		Command: *command,
		Limits:  runner.Limits{Timeout: *timeout},
	}

	if *virtualWrite != "" {
		payload := []byte(*data)
		if *dataBase64 != "" {
			payload, err = base64.StdEncoding.DecodeString(*dataBase64)
			if err != nil {
				fatal(fmt.Errorf("data-base64: %w", err))
			}
		}
		res, err := task.VirtualWrite(ctx, *virtualWrite, payload)
		if err != nil {
			fatal(err)
		}
		printResult("virtual write", res)
	}
	if *virtualRead != "" {
		vr, err := task.VirtualRead(ctx, *virtualRead)
		if err != nil {
			fatal(err)
		}
		printResult("virtual read", vr.Result)
		fmt.Println("data:")
		fmt.Println(string(vr.Data))
	}

	res, err := task.Run(ctx, req)
	if err != nil {
		fatal(err)
	}
	printResult("command 1", res)

	// Session state (cwd, exports, shell functions) only survives while the
	// same Task object lives in this process. It is not a substitute for the
	// task context's explicit cwd/env.
	if *command2 != "" {
		if p.Scope != runner.ScopeSession {
			fmt.Fprintln(os.Stderr, "note: -cmd2 is only meaningful with -scope session")
		}
		res2, err := task.Run(ctx, runner.Request{Command: *command2, Limits: runner.Limits{Timeout: *timeout}})
		if err != nil {
			fatal(err)
		}
		printResult("command 2", res2)
	}
}

func printResult(label string, res *runner.Result) {
	fmt.Printf("\n== %s ==\n", label)
	fmt.Printf("backend=%s scope=%s profile=%s enforcement=%s\n",
		res.Backend, res.Scope, res.Profile, res.Enforcement)
	fmt.Printf("exit=%d reason=%s denied=%v attribution=%s network=%s\n",
		res.ExitCode, res.Reason, res.Denied, res.Attribution, res.Network)
	if len(res.EnforcementGaps) > 0 {
		fmt.Printf("gaps=%s\n", strings.Join(res.EnforcementGaps, ", "))
	}
	if len(res.WritableRoots) > 0 {
		fmt.Printf("writable roots: %s\n", strings.Join(res.WritableRoots, ", "))
	}
	for _, d := range res.Degradations {
		fmt.Printf("degradation [%s] %s\n", d.Severity, d.Reason)
	}
	for _, v := range res.Violations {
		fmt.Printf("violation %s %s %s\n", v.Rule, v.Operation, v.Path)
	}
	if len(res.Stdout) > 0 {
		fmt.Printf("--- stdout ---\n%s", res.Stdout)
	}
	if len(res.Stderr) > 0 {
		fmt.Printf("--- stderr ---\n%s", res.Stderr)
	}
}

func modeOf(v string) runner.Mode {
	switch v {
	case "strict":
		return runner.ModeStrict
	case "standard":
		return runner.ModeStandard
	case "none":
		return runner.ModeNone
	default:
		return ""
	}
}

func scopeOf(v string) runner.Scope {
	switch v {
	case "command", "":
		return runner.ScopeCommand
	case "session":
		return runner.ScopeSession
	case "process":
		return runner.ScopeProcess
	default:
		return ""
	}
}

func profileOf(v string) runner.Profile {
	switch v {
	case "write-scope", "":
		return runner.ProfileWriteScope
	case "deny-default":
		return runner.ProfileDenyDefault
	default:
		return ""
	}
}

func splitList(v string) []string {
	if strings.TrimSpace(v) == "" {
		return nil
	}
	var out []string
	for _, item := range strings.Split(v, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "sdk-example:", err)
	os.Exit(1)
}
