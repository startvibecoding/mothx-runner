package runner

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
)

func RunExecServerCLI(parent context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("exec-server", flag.ContinueOnError)
	flags.SetOutput(stderr)
	workspace := flags.String("workspace", "", "canonical absolute workspace")
	runID := flags.String("run-id", "", "owning run ID")
	mode := flags.String("mode", "standard", "standard or strict")
	stateDir := flags.String("state-dir", "", "private task state directory")
	bound := flags.Bool("bound", false, "require a fixed startup binding before hello (standard only)")
	managed := flags.Bool("managed-readiness", false, "serve only a managed readiness check (Linux, local --bound only)")
	resident := flags.Bool("resident", false, "serve independent channels on a private Linux control socket or SSH subsystem")
	sshTarget := flags.String("ssh-target", "", "fixed target for the SSH subsystem")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 || *workspace == "" || (*mode != "standard" && *mode != "strict") || *bound && *mode != "standard" ||
		*managed && !*bound || !*resident && *sshTarget == "" && *runID == "" ||
		(*resident || *sshTarget != "") && (*runID != "" || *mode != "standard" || *bound) ||
		*resident && *sshTarget == "" && *stateDir == "" || *sshTarget != "" && *stateDir != "" {
		flags.Usage()
		return 2
	}
	signals := []os.Signal{os.Interrupt, syscall.SIGTERM}
	if !*resident || *sshTarget != "" {
		signals = append(signals, syscall.SIGPIPE)
	}
	ctx, stop := signal.NotifyContext(parent, signals...)
	defer stop()
	input, ok := stdin.(io.ReadCloser)
	if !ok {
		input = io.NopCloser(stdin)
	}
	opts := ExecServerOptions{RunID: *runID, Workspace: *workspace, Mode: Mode(*mode)}
	var err error
	if *sshTarget != "" && *resident {
		err = ServeResidentSSHExec(ctx, *sshTarget, *workspace, input, stdout)
	} else if *sshTarget != "" {
		err = ServeSSHExec(ctx, *sshTarget, *workspace, input, stdout)
	} else if *resident {
		control, _ := stdin.(*os.File)
		err = ServeResidentExec(ctx, *stateDir, *workspace, control)
	} else if *bound {
		if *managed {
			opts.readinessOnly = true
			opts.Readiness, err = installedReadiness(opts.Workspace)
		}
		if err == nil {
			err = ServeBoundExec(ctx, *stateDir, opts, input, stdout)
		}
	} else {
		var engine *Runner
		engine, err = New(Options{StateDir: *stateDir})
		if err == nil {
			err = engine.ServeExec(ctx, opts, input, stdout)
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "mothx-runner: %v\n", err)
		return 125
	}
	return 0
}
