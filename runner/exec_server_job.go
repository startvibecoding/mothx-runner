package runner

import (
	"context"
	"os"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/startvibecoding/mothx-runner/internal/policy"
)

type hostedJob struct {
	job      *Job
	input    *os.File
	pty      bool
	index    int64
	finished chan struct{}
}

func (hosted *hostedJob) wait() {
	<-hosted.finished
}

func (hosted *hostedJob) done() bool {
	select {
	case <-hosted.finished:
		return true
	default:
		return false
	}
}

func (server *execServer) workspaceValid() bool {
	root, err := policy.Canonical(server.opts.Workspace)
	if err != nil || root != server.opts.Workspace {
		return false
	}
	info, err := os.Stat(root)
	return err == nil && os.SameFile(info, server.root) && (server.opts.ssh == nil || server.opts.ssh.valid(info))
}

func (server *execServer) terminalEnabled() bool {
	return server.opts.binding != nil && server.opts.binding.PTY && server.opts.ssh == nil && server.opts.Mode == ModeStandard && server.backend == "bwrap"
}

func (server *execServer) start(ctx context.Context, request execRequest) (any, string) {
	if len(server.jobs) >= execJobLimit || server.task.ActiveCommands() >= execActiveLimit {
		return nil, "job_limit"
	}
	if strings.TrimSpace(request.Command) == "" || strings.ContainsRune(request.Command, 0) || request.TimeoutMS < 0 || request.TimeoutMS > execTimeoutLimit {
		return nil, "invalid_command"
	}
	if request.PTY && (!server.terminalEnabled() || !request.Stdin) {
		return nil, "pty_unavailable"
	}
	if request.Stdin && (server.opts.Mode != ModeStandard || server.opts.ssh != nil) {
		return nil, "stdin_unavailable"
	}
	if !server.workspaceValid() {
		return nil, "workspace_changed"
	}
	dir := request.WorkDir
	if dir == "" {
		dir = server.opts.Workspace
	}
	if server.opts.ssh != nil && dir != server.opts.Workspace {
		return nil, "invalid_workdir"
	}
	resolved, err := policy.Canonical(dir)
	if err != nil || resolved != dir || !policy.Contains(server.opts.Workspace, dir) {
		return nil, "invalid_workdir"
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return nil, "invalid_workdir"
	}
	timeout := time.Duration(request.TimeoutMS) * time.Millisecond
	if timeout == 0 {
		timeout = 45 * time.Second
	}
	handle, err := randomID("job")
	if err != nil || server.jobs[handle] != nil {
		return nil, "handle_unavailable"
	}
	launch := Request{Command: request.Command, Shell: "/bin/sh", WorkDir: dir, Limits: Limits{Timeout: timeout}}
	if binding := server.opts.binding; binding != nil {
		launch.Command, launch.Shell = "", ""
		launch.Argv = []string{binding.Shell, "-c", request.Command}
		launch.Env = binding.Env
	}
	hosted := &hostedJob{finished: make(chan struct{})}
	if request.PTY {
		terminal, openErr := openExecTerminal()
		if openErr != nil {
			return nil, "pty_unavailable"
		}
		hosted.input, hosted.index, hosted.pty = terminal.Master, 1, true
		hosted.job, err = server.task.startWithTerminal(ctx, launch, nil, terminal)
		if err != nil {
			_ = terminal.Slave.Close()
		}
	} else if request.Stdin {
		reader, writer, err := os.Pipe()
		if err != nil {
			return nil, "stdin_unavailable"
		}
		defer reader.Close()
		launch.Stdin = reader
		hosted.input, hosted.index = writer, 1
	}
	if !request.PTY {
		hosted.job, err = server.task.Start(ctx, launch)
	}
	if err != nil {
		if hosted.input != nil {
			_ = hosted.input.Close()
		}
		return nil, "start_failed"
	}
	server.jobs[handle] = hosted
	go func() {
		defer close(hosted.finished)
		<-hosted.job.Done()
		if hosted.input != nil {
			_ = hosted.input.Close()
		}
	}()
	receipt := map[string]any{"handle": handle, "inputIndex": hosted.index}
	if hosted.pty {
		receipt["pty"] = true
	}
	return receipt, ""
}

func (server *execServer) write(ctx context.Context, request execRequest) (any, string) {
	hosted := server.jobs[request.Handle]
	if hosted == nil {
		return nil, "unknown_job"
	}
	if hosted.done() || hosted.index == 0 {
		return nil, "stdin_closed"
	}
	if request.Index != hosted.index {
		return nil, "stale_input"
	}
	if hosted.pty {
		line, ok := strings.CutSuffix(request.Text, "\n")
		if request.EOF || !ok || !utf8.ValidString(line) || strings.IndexFunc(line, func(char rune) bool { return !unicode.IsPrint(char) }) >= 0 {
			return nil, "invalid_input"
		}
	}
	if len(request.Text) > execInputLimit || strings.ContainsRune(request.Text, 0) || request.Text == "" && !request.EOF {
		return nil, "invalid_input"
	}
	if !server.workspaceValid() {
		return nil, "workspace_changed"
	}
	if ctx.Err() != nil {
		return nil, "cancelled"
	}
	if request.Text != "" {
		err := hosted.input.SetWriteDeadline(time.Now().Add(2 * time.Second))
		if err == nil {
			_, err = hosted.input.WriteString(request.Text)
		}
		if err != nil {
			hosted.index = 0
			_ = hosted.input.Close()
			return nil, "delivery_unknown"
		}
	}
	hosted.index++
	if request.EOF {
		hosted.index = 0
		if err := hosted.input.Close(); err != nil {
			return nil, "delivery_unknown"
		}
	}
	return map[string]any{"written": len(request.Text), "inputIndex": hosted.index}, ""
}

func (server *execServer) control(request execRequest) (any, string) {
	hosted := server.jobs[request.Handle]
	if hosted == nil {
		return nil, "unknown_job"
	}
	done := hosted.done()
	switch request.Op {
	case "status":
		if !done {
			return map[string]any{"done": false, "inputIndex": hosted.index}, ""
		}
		result := hosted.job.Wait()
		exit := map[string]any{
			"exitCode": result.ExitCode, "signal": result.Signal, "reason": result.Reason,
			"durationMs": result.Duration.Milliseconds(), "treeKilled": result.TreeKilled,
			"backend": result.Backend, "mode": result.Mode, "network": result.Network,
			"enforcement": result.Enforcement, "enforcementGaps": result.EnforcementGaps,
			"denied": result.Denied, "launcherFailed": result.LauncherFailed,
			"truncatedStdout": result.TruncatedStdout, "truncatedStderr": result.TruncatedStderr,
		}
		return map[string]any{"done": true, "inputIndex": 0, "exit": exit}, ""
	case "read":
		page, err := hosted.job.proc.Output(request.Stream, request.Cursor, execPageLimit)
		if err != nil {
			return nil, "invalid_read"
		}
		if page.Data == nil {
			page.Data = []byte{}
		}
		return map[string]any{"done": done, "dataBase64": page.Data, "cursor": page.Next, "droppedBytes": page.Dropped, "more": page.More}, ""
	case "cancel":
		hosted.index = 0
		hosted.job.Kill()
		return map[string]any{"done": done}, ""
	case "release":
		if !done {
			return nil, "job_active"
		}
		delete(server.jobs, request.Handle)
		return map[string]any{"released": true}, ""
	default:
		return nil, "invalid_request"
	}
}
