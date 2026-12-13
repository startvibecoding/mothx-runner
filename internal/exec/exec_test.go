//go:build !windows

package exec

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/startvibecoding/mothx-runner/internal/model"
)

func requirePOSIXShell(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("test needs a POSIX shell")
	}
}

func TestRunCapturesStdoutAndExitCode(t *testing.T) {
	requirePOSIXShell(t)

	outcome, err := Run(context.Background(), Options{
		Argv: []string{"/bin/sh", "-c", "echo out; echo err >&2; exit 3"},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if outcome.ExitCode != 3 || outcome.Reason != model.TermExited {
		t.Fatalf("outcome = %+v, want exit 3 / exited", outcome)
	}
	if strings.TrimSpace(string(outcome.Stdout)) != "out" {
		t.Fatalf("stdout = %q", outcome.Stdout)
	}
	if strings.TrimSpace(string(outcome.Stderr)) != "err" {
		t.Fatalf("stderr = %q", outcome.Stderr)
	}
}

func TestRunClosesStdinByDefault(t *testing.T) {
	requirePOSIXShell(t)

	start := time.Now()
	outcome, err := Run(context.Background(), Options{Argv: []string{"/bin/sh", "-c", "cat"}})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if outcome.ExitCode != 0 || len(outcome.Stdout) != 0 {
		t.Fatalf("outcome = %+v, want an empty successful run", outcome)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("an empty stdin must not make the command hang")
	}
}

func TestRunFailsToStartUnknownBinary(t *testing.T) {
	if _, err := Run(context.Background(), Options{Argv: []string{"mothx-runner-does-not-exist"}}); err == nil {
		t.Fatal("starting an unknown binary must fail")
	}
	if _, err := Run(context.Background(), Options{}); err == nil {
		t.Fatal("an empty argv must be rejected")
	}
}

func TestRunTimeoutKillsTheProcessTree(t *testing.T) {
	requirePOSIXShell(t)

	dir := t.TempDir()
	pidFile := filepath.Join(dir, "child.pid")

	outcome, err := Run(context.Background(), Options{
		Argv: []string{"/bin/sh", "-c",
			"sleep 30 & echo $! > " + pidFile + "; wait"},
		Timeout:     300 * time.Millisecond,
		GracePeriod: 200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if outcome.Reason != model.TermTimeout {
		t.Fatalf("reason = %q, want timeout", outcome.Reason)
	}
	if !outcome.TreeKilled {
		t.Fatal("the unix executor must report that it killed the tree")
	}

	raw, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("child pid file: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatalf("parse pid: %v", err)
	}

	// The grandchild must be gone; signal 0 only checks for existence.
	deadline := time.Now().Add(2 * time.Second)
	for {
		err := syscall.Kill(pid, 0)
		if err != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("grandchild %d survived the timeout", pid)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestRunCancellationStopsTheProcess(t *testing.T) {
	requirePOSIXShell(t)

	ctx, cancel := context.WithCancel(context.Background())
	proc, err := Start(ctx, Options{Argv: []string{"/bin/sh", "-c", "sleep 30"}})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}

	go func() {
		time.Sleep(100 * time.Millisecond)
		cancel()
	}()

	outcome := proc.Wait()
	if outcome.Reason != model.TermCanceled {
		t.Fatalf("reason = %q, want canceled", outcome.Reason)
	}
}

func TestProcessKillIsIdempotent(t *testing.T) {
	requirePOSIXShell(t)

	proc, err := Start(context.Background(), Options{Argv: []string{"/bin/sh", "-c", "sleep 30"}})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	proc.Kill()
	proc.Kill()

	outcome := proc.Wait()
	if outcome.Reason != model.TermCanceled {
		t.Fatalf("reason = %q, want canceled", outcome.Reason)
	}
	select {
	case <-proc.Done():
	default:
		t.Fatal("Done must be closed after Wait")
	}
}

func TestRunTruncatesLongOutput(t *testing.T) {
	requirePOSIXShell(t)

	outcome, err := Run(context.Background(), Options{
		Argv:      []string{"/bin/sh", "-c", "i=0; while [ $i -lt 2000 ]; do echo 0123456789; i=$((i+1)); done"},
		MaxOutput: 128,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(outcome.Stdout) > 128 {
		t.Fatalf("retained %d bytes, want at most 128", len(outcome.Stdout))
	}
	if outcome.TruncatedStdout == 0 {
		t.Fatal("truncation must be reported")
	}
	if !strings.HasPrefix(string(outcome.Stdout), "0123456789") {
		t.Fatal("the head of the output must be retained")
	}
}

func TestRunRunsCleanupExactlyOnce(t *testing.T) {
	requirePOSIXShell(t)

	var calls int32
	_, err := Run(context.Background(), Options{
		Argv:    []string{"/bin/sh", "-c", "true"},
		Cleanup: []func(){func() { atomic.AddInt32(&calls, 1) }},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("cleanup ran %d times, want 1", got)
	}
}

func TestRunRunsCleanupOnLaunchFailure(t *testing.T) {
	var calls int32
	if _, err := Run(context.Background(), Options{
		Argv:    []string{"mothx-runner-does-not-exist"},
		Cleanup: []func(){func() { atomic.AddInt32(&calls, 1) }},
	}); err == nil {
		t.Fatal("expected a launch failure")
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("cleanup ran %d times, want 1", got)
	}
}

func TestRunReportsSignalledTermination(t *testing.T) {
	requirePOSIXShell(t)

	outcome, err := Run(context.Background(), Options{
		Argv: []string{"/bin/sh", "-c", "kill -TERM $$"},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if outcome.Reason != model.TermSignaled {
		t.Fatalf("reason = %q, want signaled", outcome.Reason)
	}
	if outcome.Signal == 0 {
		t.Fatal("the terminating signal must be reported")
	}
}

func TestRunUsesWorkingDirectoryAndEnv(t *testing.T) {
	requirePOSIXShell(t)

	dir := t.TempDir()
	outcome, err := Run(context.Background(), Options{
		Argv: []string{"/bin/sh", "-c", "pwd; echo $MOTHX_TEST"},
		Dir:  dir,
		Env:  []string{"PATH=/usr/bin:/bin", "MOTHX_TEST=value"},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	out := string(outcome.Stdout)
	if !strings.Contains(out, dir) {
		t.Fatalf("stdout %q does not contain the working directory %q", out, dir)
	}
	if !strings.Contains(out, "value") {
		t.Fatalf("stdout %q does not contain the injected environment", out)
	}
}

func TestRunForwardsToSink(t *testing.T) {
	requirePOSIXShell(t)

	var sink strings.Builder
	outcome, err := Run(context.Background(), Options{
		Argv:   []string{"/bin/sh", "-c", "echo hello"},
		Stdout: &sink,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !strings.Contains(sink.String(), "hello") {
		t.Fatalf("sink = %q, want the forwarded output", sink.String())
	}
	if !strings.Contains(string(outcome.Stdout), "hello") {
		t.Fatal("the captured copy must be kept as well")
	}
}
