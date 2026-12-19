package runner

import (
	"context"
	"testing"
	"time"
)

func TestExecServerPTY(test *testing.T) {
	engine := newTestRunner(test)
	requireExecServer(test, engine)
	ctx, cancel := context.WithTimeout(test.Context(), 10*time.Second)
	defer cancel()
	server, err := engine.newExecServer(ctx, ExecServerOptions{Workspace: test.TempDir(), RunID: "run", Mode: ModeStandard})
	if err != nil {
		test.Fatal(err)
	}
	defer server.task.Close(true)
	request := execRequest{Command: `test -t 0 && test -t 1 && test -t 2 && read -r value && printf 'seen:%s' "$value" && printf ' stderr' >&2`, Stdin: true, PTY: true, TimeoutMS: 3000}
	if _, code := server.start(ctx, request); code != "pty_unavailable" {
		test.Fatal(code)
	}
	server.opts.binding = &execBinding{Shell: "/bin/sh", PTY: true}
	receipt, code := server.start(ctx, request)
	if code != "" {
		test.Fatal(code)
	}
	handle := receipt.(map[string]any)["handle"].(string)
	hosted := server.jobs[handle]
	for _, bad := range []string{"no newline", "a\nb\n", "\x03\n", "\r\n", "\x1b[A\n", "\t\n"} {
		if _, code := server.write(ctx, execRequest{Handle: handle, Index: 1, Text: bad}); code != "invalid_input" {
			test.Fatalf("%q: %s", bad, code)
		}
	}
	if _, code := server.write(ctx, execRequest{Handle: handle, Index: 1, Text: "ok\n", EOF: true}); code != "invalid_input" {
		test.Fatal(code)
	}
	if _, code := server.write(ctx, execRequest{Handle: handle, Index: 1, Text: "ok\n"}); code != "" {
		test.Fatal(code)
	}
	hosted.wait()
	result := hosted.job.Wait()
	if result.ExitCode != 0 || string(result.Stdout) != "seen:ok stderr" || len(result.Stderr) != 0 {
		test.Fatalf("exit=%d stdout=%q stderr=%q", result.ExitCode, result.Stdout, result.Stderr)
	}
	for _, reason := range []string{"timeout", "canceled"} {
		request.Command = "read -r value"
		request.TimeoutMS = 100
		receipt, code = server.start(ctx, request)
		if code != "" {
			test.Fatal(code)
		}
		handle = receipt.(map[string]any)["handle"].(string)
		hosted = server.jobs[handle]
		if reason == "canceled" {
			_, _ = server.control(execRequest{Op: "cancel", Handle: handle})
		}
		hosted.wait()
		if got := hosted.job.Wait().Reason; string(got) != reason {
			test.Fatalf("got %s want %s", got, reason)
		}
	}
}
