//go:build !windows

package runner

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func sessionTask(t *testing.T, r *Runner, root string, scope Scope) *Task {
	t.Helper()
	id := "session-" + strings.ReplaceAll(t.Name(), "/", "-")
	task, err := r.Task(id, Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard, Scope: scope})
	if err != nil {
		t.Fatalf("Task: %v", err)
	}
	t.Cleanup(func() { _ = task.Close(true) })
	return task
}

func TestSessionScopePersistsShellState(t *testing.T) {
	r := newTestRunner(t)
	root := t.TempDir()
	sub := filepath.Join(root, "sub")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	task := sessionTask(t, r, root, ScopeSession)

	first, err := task.Run(context.Background(), Request{Command: "cd " + quotePath(sub) + "; export MOTHX_SESSION=hello; echo $$"})
	if err != nil {
		t.Fatalf("first Run: %v", err)
	}
	if first.Scope != ScopeSession {
		t.Fatalf("scope = %q, want session", first.Scope)
	}
	pid := strings.TrimSpace(string(first.Stdout))

	second, err := task.Run(context.Background(), Request{Command: "pwd; echo ${MOTHX_SESSION:-unset}; echo $$"})
	if err != nil {
		t.Fatalf("second Run: %v", err)
	}
	out := string(second.Stdout)
	if !strings.Contains(out, filepath.Base(sub)) {
		t.Fatalf("cwd did not persist: %q", out)
	}
	if !strings.Contains(out, "hello") {
		t.Fatalf("export did not persist: %q", out)
	}
	lines := strings.Fields(out)
	if len(lines) < 3 || lines[len(lines)-1] != pid {
		t.Fatalf("shell pid changed across commands: got %q, want %q", out, pid)
	}
}

func TestSessionScopeTimeoutKillsAndRestartsTheShell(t *testing.T) {
	r := newTestRunner(t)
	root := t.TempDir()
	task := sessionTask(t, r, root, ScopeSession)

	if _, err := task.Run(context.Background(), Request{Command: "export MOTHX_GEN=old; echo ready"}); err != nil {
		t.Fatalf("Run: %v", err)
	}

	res, err := task.Run(context.Background(), Request{
		Command: "sleep 5",
		Limits:  Limits{Timeout: 100 * time.Millisecond},
	})
	if err != nil {
		t.Fatalf("timeout Run: %v", err)
	}
	if res.Reason != TermTimeout {
		t.Fatalf("reason = %q, want timeout (exit=%d stderr=%q)", res.Reason, res.ExitCode, res.Stderr)
	}

	after, err := task.Run(context.Background(), Request{Command: "echo ${MOTHX_GEN:-fresh}"})
	if err != nil {
		t.Fatalf("after Run: %v", err)
	}
	if got := strings.TrimSpace(string(after.Stdout)); got != "fresh" {
		t.Fatalf("session state survived the timeout (%q); the shell was not restarted", got)
	}
}

func TestSessionScopeExitEndsTheShellAndNextCommandRestarts(t *testing.T) {
	r := newTestRunner(t)
	root := t.TempDir()
	task := sessionTask(t, r, root, ScopeSession)

	res, err := task.Run(context.Background(), Request{Command: "exit 7"})
	if err != nil {
		t.Fatalf("exit Run: %v", err)
	}
	if res.ExitCode != 7 {
		t.Fatalf("exit code = %d, want 7 (stderr=%q)", res.ExitCode, res.Stderr)
	}
	next, err := task.Run(context.Background(), Request{Command: "echo alive"})
	if err != nil {
		t.Fatalf("next Run: %v", err)
	}
	if strings.TrimSpace(string(next.Stdout)) != "alive" {
		t.Fatalf("next stdout = %q", next.Stdout)
	}
}

func TestSessionScopeAppliesRequestEnvAndWorkDir(t *testing.T) {
	r := newTestRunner(t)
	root := t.TempDir()
	sub := filepath.Join(root, "sub")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	task := sessionTask(t, r, root, ScopeSession)

	res, err := task.Run(context.Background(), Request{
		Command: "echo ${MOTHX_REQ:-unset}; pwd",
		WorkDir: sub,
		Env:     map[string]string{"MOTHX_REQ": "present"},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	out := string(res.Stdout)
	if !strings.Contains(out, "present") || !strings.Contains(out, filepath.Base(sub)) {
		t.Fatalf("request env/workdir not applied: %q", out)
	}
}

func TestSessionScopeDoesNotReintroduceMaskedEnv(t *testing.T) {
	r := newTestRunner(t)
	root := t.TempDir()
	task, err := r.Task("session-masked-env", Policy{
		WorkspaceRoots:    []string{root},
		Mode:              ModeStandard,
		Scope:             ScopeSession,
		CredentialMaskEnv: []string{"MOTHX_MASKED"},
	})
	if err != nil {
		t.Fatalf("Task: %v", err)
	}
	t.Cleanup(func() { _ = task.Close(true) })

	res, err := task.Run(context.Background(), Request{
		Command: `echo "${MOTHX_MASKED:-absent}"`,
		Env:     map[string]string{"MOTHX_MASKED": "secret"},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if got := strings.TrimSpace(string(res.Stdout)); got != "absent" {
		t.Fatalf("credentialMaskEnv was bypassed through the request overlay: %q", got)
	}
}

func TestSessionScopeRejectsBackgroundCommands(t *testing.T) {
	r := newTestRunner(t)
	root := t.TempDir()
	task := sessionTask(t, r, root, ScopeSession)

	if _, err := task.Start(context.Background(), Request{Command: "echo hi"}); err == nil {
		t.Fatal("session scope must reject background commands")
	}
}

func TestProcessScopeRunsAndReportsScope(t *testing.T) {
	r := newTestRunner(t)
	root := t.TempDir()
	task := sessionTask(t, r, root, ScopeProcess)

	res, err := task.Run(context.Background(), Request{Command: "echo process-ok"})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Scope != ScopeProcess {
		t.Fatalf("scope = %q, want process", res.Scope)
	}
	if res.ExitCode != 0 || strings.TrimSpace(string(res.Stdout)) != "process-ok" {
		t.Fatalf("exit=%d stdout=%q stderr=%q", res.ExitCode, res.Stdout, res.Stderr)
	}
}

func TestSessionScopeSupportsStdinAndOutputLimits(t *testing.T) {
	r := newTestRunner(t)
	root := t.TempDir()
	task := sessionTask(t, r, root, ScopeSession)

	res, err := task.Run(context.Background(), Request{
		Command: "cat",
		Stdin:   strings.NewReader("payload"),
	})
	if err != nil {
		t.Fatalf("stdin Run: %v", err)
	}
	if strings.TrimSpace(string(res.Stdout)) != "payload" {
		t.Fatalf("stdin was not delivered: %q", res.Stdout)
	}

	res, err = task.Run(context.Background(), Request{
		Command: "printf 0123456789",
		Limits:  Limits{MaxOutput: 5},
	})
	if err != nil {
		t.Fatalf("limit Run: %v", err)
	}
	if len(res.Stdout) > 5 || res.TruncatedStdout < 5 {
		t.Fatalf("stdout = %q, truncated = %d; want a capped head/tail view", res.Stdout, res.TruncatedStdout)
	}
}
