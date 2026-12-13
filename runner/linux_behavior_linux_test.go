//go:build linux

package runner

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/startvibecoding/mothx-runner/internal/backend/linuxbwrap"
)

// outsideDir returns a host directory that is not under /tmp.
//
// /tmp inside the sandbox is the task scratch directory, so a test that uses
// t.TempDir() as "somewhere outside the writable roots" would actually be
// writing into scratch (or into a path that does not exist at all).
func outsideDir(t *testing.T) string {
	t.Helper()
	for _, base := range []string{"/var/tmp", "/dev/shm"} {
		if info, err := os.Stat(base); err == nil && info.IsDir() {
			dir, err := os.MkdirTemp(base, "mothx-outside-")
			if err == nil {
				t.Cleanup(func() { _ = os.RemoveAll(dir) })
				return dir
			}
		}
	}
	t.Skip("no host directory outside /tmp is available for this test")
	return ""
}

func linuxRunner(t *testing.T) *Runner {
	t.Helper()
	r, err := New(Options{StateDir: t.TempDir()})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return r
}

func expectBackend(t *testing.T, res *Result, want string) {
	t.Helper()
	if res.Backend != want {
		t.Skipf("host selected backend %q instead of %q (enforcement=%s)", res.Backend, want, res.Enforcement)
	}
}

func TestLinuxExitCodesAndSignals(t *testing.T) {
	r := linuxRunner(t)
	root := t.TempDir()

	cases := []struct {
		name    string
		command string
		code    int
		reason  TermReason
		signal  int
	}{
		{"success", "exit 0", 0, TermExited, 0},
		{"arbitrary code", "exit 42", 42, TermExited, 0},
		{"command not found code", "exit 127", 127, TermExited, 0},
		{"not executable code", "exit 126", 126, TermExited, 0},
		// A shell catches a signal addressed to itself and exits with
		// 128+signal instead of dying from it. That is shell behaviour, not
		// runner behaviour, so the exit code is what must be asserted here.
		{"sigterm via shell", "kill -TERM $$", 143, TermExited, 0},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := r.RunOnce(context.Background(), Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard}, Request{Command: tc.command})
			if err != nil {
				t.Fatalf("RunOnce: %v", err)
			}
			if res.Reason != tc.reason {
				t.Fatalf("reason = %q, want %q (res=%+v)", res.Reason, tc.reason, res)
			}
			if tc.reason == TermExited && res.ExitCode != tc.code {
				t.Fatalf("exit code = %d, want %d", res.ExitCode, tc.code)
			}
			if tc.reason == TermSignaled && res.Signal != tc.signal {
				t.Fatalf("signal = %d, want %d", res.Signal, tc.signal)
			}
		})
	}

	// A process that really dies from a signal (no shell in between) must be
	// reported as signaled with the signal number.
	for _, tc := range []struct {
		name   string
		signal syscall.Signal
	}{
		{"sigterm", syscall.SIGTERM},
		{"sigkill", syscall.SIGKILL},
	} {
		t.Run("direct "+tc.name, func(t *testing.T) {
			job, err := r.Task("signal-"+tc.name, Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard})
			if err != nil {
				t.Fatalf("Task: %v", err)
			}
			defer func() { _ = job.Close(true) }()

			started, err := job.Start(context.Background(), Request{Argv: []string{"/bin/sleep", "30"}})
			if err != nil {
				t.Fatalf("Start: %v", err)
			}
			time.Sleep(100 * time.Millisecond)
			if err := syscall.Kill(started.PID(), tc.signal); err != nil {
				t.Fatalf("kill: %v", err)
			}
			res := started.Wait()
			if res.Reason != TermSignaled {
				t.Fatalf("reason = %q, want signaled (res=%+v)", res.Reason, res)
			}
			if res.Signal != int(tc.signal) {
				t.Fatalf("signal = %d, want %d", res.Signal, tc.signal)
			}
		})
	}
}

func TestLinuxStdinModes(t *testing.T) {
	r := linuxRunner(t)
	root := t.TempDir()

	// A nil stdin is an immediately closed stdin, so cat returns at once.
	res, err := r.RunOnce(context.Background(), Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard}, Request{Command: "cat"})
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if res.ExitCode != 0 || len(res.Stdout) != 0 {
		t.Fatalf("empty stdin: %+v", res)
	}

	// A text reader is forwarded to the command.
	res, err = r.RunOnce(context.Background(), Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard}, Request{
		Command: "cat",
		Stdin:   strings.NewReader("from-stdin"),
	})
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if string(res.Stdout) != "from-stdin" {
		t.Fatalf("stdout = %q", res.Stdout)
	}
}

func TestLinuxOutputStreamsAreSeparateAndTruncated(t *testing.T) {
	r, err := New(Options{StateDir: t.TempDir(), MaxOutput: 200})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	root := t.TempDir()

	// Head and tail are kept, the middle is dropped, and stdout/stderr never
	// mix.
	command := "echo head-marker; echo err-marker >&2; " +
		"i=0; while [ $i -lt 200 ]; do echo 0123456789; i=$((i+1)); done; echo tail-marker"
	res, err := r.RunOnce(context.Background(), Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard}, Request{Command: command})
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if !strings.Contains(string(res.Stdout), "head-marker") {
		t.Fatalf("stdout head missing: %q", res.Stdout)
	}
	if !strings.Contains(string(res.Stderr), "err-marker") {
		t.Fatalf("stderr missing: %q", res.Stderr)
	}
	if strings.Contains(string(res.Stderr), "head-marker") {
		t.Fatalf("streams are mixed: %q", res.Stderr)
	}
	if len(res.Stdout) > 200 {
		t.Fatalf("retained %d bytes, want <= 200", len(res.Stdout))
	}
	if res.TruncatedStdout == 0 {
		t.Fatal("truncation must be reported")
	}
}

func TestLinuxMultipleWorkspaceRoots(t *testing.T) {
	r := linuxRunner(t)
	first := t.TempDir()
	second := t.TempDir()
	outside := outsideDir(t)

	res, err := r.RunOnce(context.Background(), Policy{WorkspaceRoots: []string{first, second}, Mode: ModeStandard}, Request{
		Command: "echo one > " + filepath.Join(first, "a.txt") + "; echo two > " + filepath.Join(second, "b.txt"),
	})
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	expectBackend(t, res, "bwrap")
	if res.ExitCode != 0 {
		t.Fatalf("writing to both roots failed: %s", res.Stderr)
	}
	for _, p := range []string{filepath.Join(first, "a.txt"), filepath.Join(second, "b.txt")} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("%s not created: %v", p, err)
		}
	}

	// A third directory outside both roots is denied.
	res, err = r.RunOnce(context.Background(), Policy{WorkspaceRoots: []string{first, second}, Mode: ModeStandard}, Request{
		Command: "echo x > " + filepath.Join(outside, "escape.txt"),
	})
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if res.ExitCode == 0 || !res.Denied {
		t.Fatalf("write outside both roots must be denied: %+v", res)
	}
}

func TestLinuxRenameAndHardlinkSemantics(t *testing.T) {
	r := linuxRunner(t)
	root := t.TempDir()
	outside := outsideDir(t)
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Rename inside the root works.
	res, err := r.RunOnce(context.Background(), Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard}, Request{
		Command: "mv " + filepath.Join(root, "a.txt") + " " + filepath.Join(root, "b.txt"),
	})
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("rename inside the root failed: %s", res.Stderr)
	}
	if _, err := os.Stat(filepath.Join(root, "b.txt")); err != nil {
		t.Fatalf("rename did not land: %v", err)
	}

	// Renaming out of the root is denied.
	res, err = r.RunOnce(context.Background(), Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard}, Request{
		Command: "mv " + filepath.Join(root, "b.txt") + " " + filepath.Join(outside, "b.txt"),
	})
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if res.ExitCode == 0 {
		t.Fatalf("renaming outside the root must fail")
	}
	if _, err := os.Stat(filepath.Join(outside, "b.txt")); err == nil {
		t.Fatal("the file escaped to the outside directory")
	}

	// A hard link across two writable roots fails: they are different mounts,
	// so link(2) returns EXDEV. This is standard mount semantics, not a sandbox
	// escape.
	second := t.TempDir()
	res, err = r.RunOnce(context.Background(), Policy{WorkspaceRoots: []string{root, second}, Mode: ModeStandard}, Request{
		Command: "ln " + filepath.Join(root, "b.txt") + " " + filepath.Join(second, "link"),
	})
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if res.ExitCode == 0 {
		t.Logf("hard link across roots unexpectedly succeeded (both roots may share a mount)")
	} else if _, err := os.Stat(filepath.Join(second, "link")); err == nil {
		t.Fatalf("hard link was created outside its mount")
	}
}

func TestLinuxNamespaceAndCapabilities(t *testing.T) {
	r := linuxRunner(t)
	root := t.TempDir()

	res, err := r.RunOnce(context.Background(), Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard}, Request{
		Command: "ls /proc | grep -c '^[0-9]'; grep CapEff /proc/self/status; id -u",
		Env:     map[string]string{"MOTHX_HOST_PID": strconv.Itoa(os.Getpid())},
	})
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	expectBackend(t, res, "bwrap")

	lines := strings.Split(strings.TrimSpace(string(res.Stdout)), "\n")
	if len(lines) != 3 {
		t.Fatalf("stdout = %q", res.Stdout)
	}

	pids, err := strconv.Atoi(strings.TrimSpace(lines[0]))
	if err != nil {
		t.Fatalf("pid count %q: %v", lines[0], err)
	}
	if pids > 8 {
		t.Fatalf("pid namespace looks shared: %d pids visible", pids)
	}

	if !strings.Contains(lines[1], "CapEff:\t0000000000000000") && !strings.Contains(lines[1], "CapEff: 0000000000000000") {
		t.Fatalf("capabilities were not dropped: %q", lines[1])
	}

	// --unshare-user maps the caller's uid to itself for an unprivileged
	// caller; bwrap only maps to 0 when it runs setuid (root).
	if strings.TrimSpace(lines[2]) != strconv.Itoa(os.Geteuid()) {
		t.Fatalf("uid inside the sandbox = %q, want %d", lines[2], os.Geteuid())
	}

	// The host pid must not be visible inside the pid namespace.
	res, err = r.RunOnce(context.Background(), Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard}, Request{
		Command: "test -d /proc/$MOTHX_HOST_PID && echo visible || echo hidden",
		Env:     map[string]string{"MOTHX_HOST_PID": strconv.Itoa(os.Getpid())},
	})
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if !strings.Contains(string(res.Stdout), "hidden") {
		t.Fatalf("host pid is visible inside the pid namespace: %q", res.Stdout)
	}
}

func TestLinuxMessageLocaleIsNormalized(t *testing.T) {
	r := linuxRunner(t)
	root := t.TempDir()

	// The host runs a Chinese locale; messages must still be English so that
	// denial detection works, while LANG (encoding) is preserved.
	res, err := r.RunOnce(context.Background(), Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard}, Request{
		Command: "echo \"lc=$LC_MESSAGES\"; echo \"lang=$LANG\"; echo x > /etc/mothx-locale-probe",
		Env:     map[string]string{"LANG": "zh_CN.UTF-8"},
	})
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if !strings.Contains(string(res.Stdout), "lc=C") {
		t.Fatalf("LC_MESSAGES must be C: %q", res.Stdout)
	}
	if !strings.Contains(string(res.Stdout), "lang=zh_CN.UTF-8") {
		t.Fatalf("LANG must survive: %q", res.Stdout)
	}
	if !res.Denied {
		t.Fatalf("the denial must be recognised despite the locale: %q", res.Stderr)
	}
}

func TestLinuxPathsWithSpacesAndUnicode(t *testing.T) {
	root := filepath.Join(t.TempDir(), "项目 目录")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	r := linuxRunner(t)
	target := filepath.Join(root, "文件 name.txt")

	res, err := r.RunOnce(context.Background(), Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard}, Request{
		Command: "echo '内容 ok' > " + strconv.Quote(target) + "; cat " + strconv.Quote(target),
	})
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("unicode path failed: %s", res.Stderr)
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatalf("file not created: %v", err)
	}
}

func TestLinuxNestedRepoDenyRefresh(t *testing.T) {
	r := linuxRunner(t)
	root := t.TempDir()
	task, err := r.Task("nested-repo", Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard})
	if err != nil {
		t.Fatalf("Task: %v", err)
	}
	defer func() { _ = task.Close(true) }()

	// The repository appears while the task is running. The deny set is
	// resolved per command, so the next command must already protect it.
	if _, err := task.Run(context.Background(), Request{
		Command: "mkdir -p " + filepath.Join(root, "sub", ".git", "hooks") + " && echo '[x]' > " + filepath.Join(root, "sub", ".git", "config"),
	}); err != nil {
		t.Fatalf("first run: %v", err)
	}

	res, err := task.Run(context.Background(), Request{
		Command: "echo hacked >> " + filepath.Join(root, "sub", ".git", "config"),
	})
	if err != nil {
		t.Fatalf("second run: %v", err)
	}
	if res.ExitCode == 0 {
		t.Fatalf("a repository created mid-task must be protected on the next command")
	}
}

func TestLinuxTaskCwdAndModeSwitch(t *testing.T) {
	r := linuxRunner(t)
	root := t.TempDir()
	sub := filepath.Join(root, "work")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}

	task, err := r.Task("cwd-task", Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard})
	if err != nil {
		t.Fatalf("Task: %v", err)
	}
	defer func() { _ = task.Close(true) }()

	if err := task.SetCwd(sub); err != nil {
		t.Fatalf("SetCwd: %v", err)
	}
	res, err := task.Run(context.Background(), Request{Command: "pwd"})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if strings.TrimSpace(string(res.Stdout)) != sub {
		t.Fatalf("pwd = %q, want %q", res.Stdout, sub)
	}

	// Switching to strict makes later writes fail, without undoing earlier ones.
	if _, err := task.Run(context.Background(), Request{Command: "echo kept > " + filepath.Join(root, "kept.txt")}); err != nil {
		t.Fatalf("write before switch: %v", err)
	}
	if err := task.SetMode(ModeStrict); err != nil {
		t.Fatalf("SetMode: %v", err)
	}
	res, err = task.Run(context.Background(), Request{Command: "echo blocked > " + filepath.Join(root, "blocked.txt")})
	if err != nil {
		t.Fatalf("Run after switch: %v", err)
	}
	if res.Mode != ModeStrict {
		t.Fatalf("mode = %q, want strict", res.Mode)
	}
	if res.ExitCode == 0 {
		t.Fatal("strict mode must block the write")
	}
	if _, err := os.Stat(filepath.Join(root, "kept.txt")); err != nil {
		t.Fatal("the earlier write must remain on disk")
	}
}

func TestLinuxResourceLimits(t *testing.T) {
	helper := buildHelper(t)
	r, err := New(Options{StateDir: t.TempDir(), HelperPath: helper})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	root := t.TempDir()

	// CPU time limit: an infinite loop must be stopped by the kernel.
	start := time.Now()
	res, err := r.RunOnce(context.Background(), Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard}, Request{
		Command: "while :; do :; done",
		Limits:  Limits{CPUTime: time.Second},
	})
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("CPU limit did not stop the loop in time: %s", elapsed)
	}
	if res.Reason == TermExited && res.ExitCode == 0 {
		t.Fatalf("an infinite loop under a CPU limit must not exit successfully: %+v", res)
	}
	if !hasApplied(res.AppliedLimits, "cpu=") {
		t.Fatalf("applied limits = %v, want a cpu entry", res.AppliedLimits)
	}
}

func TestLinuxForkBombIsContained(t *testing.T) {
	helper := buildHelper(t)
	r, err := New(Options{StateDir: t.TempDir(), HelperPath: helper})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	root := t.TempDir()

	// A command that keeps forking must be killed with its whole tree at the
	// timeout, leaving no sleepers behind.
	res, err := r.RunOnce(context.Background(), Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard}, Request{
		Command: "while :; do sleep 321 & done",
		Limits:  Limits{Timeout: 300 * time.Millisecond},
	})
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if res.Reason != TermTimeout {
		t.Fatalf("reason = %q, want timeout", res.Reason)
	}

	deadline := time.Now().Add(3 * time.Second)
	for {
		out, _ := exec.Command("pgrep", "-f", "sleep 321").Output()
		if strings.TrimSpace(string(out)) == "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("forked sleepers survived the timeout: %s", out)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestLinuxLingeringGrandchildDoesNotHang(t *testing.T) {
	r := linuxRunner(t)
	root := t.TempDir()

	// The shell exits while a grandchild keeps stdout open. The executor must
	// not wait for the grandchild's lifetime.
	start := time.Now()
	res, err := r.RunOnce(context.Background(), Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard}, Request{
		Command: "(sleep 5 &) ; echo done",
	})
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("run blocked on a lingering grandchild: %s", elapsed)
	}
	if !strings.Contains(string(res.Stdout), "done") {
		t.Fatalf("stdout = %q", res.Stdout)
	}
}

func TestLinuxConcurrentCommandsInOneTask(t *testing.T) {
	r := linuxRunner(t)
	root := t.TempDir()

	task, err := r.Task("concurrent", Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard})
	if err != nil {
		t.Fatalf("Task: %v", err)
	}
	defer func() { _ = task.Close(true) }()

	var wg sync.WaitGroup
	results := make([]*Result, 4)
	errs := make([]error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i], errs[i] = task.Run(context.Background(), Request{
				Command: fmt.Sprintf("echo worker-%d > %s; cat %s", i,
					filepath.Join(root, fmt.Sprintf("w%d.txt", i)),
					filepath.Join(root, fmt.Sprintf("w%d.txt", i))),
			})
		}(i)
	}
	wg.Wait()

	for i := 0; i < 4; i++ {
		if errs[i] != nil {
			t.Fatalf("worker %d: %v", i, errs[i])
		}
		if results[i].ExitCode != 0 {
			t.Fatalf("worker %d failed: %s", i, results[i].Stderr)
		}
	}
}

func TestLinuxAsyncJobCapturesOutput(t *testing.T) {
	r := linuxRunner(t)
	root := t.TempDir()

	task, err := r.Task("job-output", Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard})
	if err != nil {
		t.Fatalf("Task: %v", err)
	}
	defer func() { _ = task.Close(true) }()

	job, err := task.Start(context.Background(), Request{Command: "echo job-stdout; echo job-stderr >&2; sleep 0.2"})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	res := job.Wait()
	if !strings.Contains(string(res.Stdout), "job-stdout") {
		t.Fatalf("stdout = %q", res.Stdout)
	}
	if !strings.Contains(string(res.Stderr), "job-stderr") {
		t.Fatalf("stderr = %q", res.Stderr)
	}
}

func TestLinuxBwrapFailureFallsBackAndSaysSo(t *testing.T) {
	// A bwrap that always fails its probe must not be selected; the chain
	// degrades to none with prefer mode and reports it.
	broken := filepath.Join(t.TempDir(), "bwrap")
	if err := os.WriteFile(broken, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	r, err := New(Options{StateDir: t.TempDir(), HelperPath: buildHelper(t)})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	r.setChain(linuxbwrap.New(broken), noneOnlyChain()[0])
	root := t.TempDir()

	res, err := r.RunOnce(context.Background(), Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard}, Request{Command: "echo hi"})
	if err != nil {
		t.Fatalf("prefer mode must degrade instead of failing: %v", err)
	}
	if res.Backend != "none" {
		t.Fatalf("backend = %q, want none", res.Backend)
	}
	var sawDegradation bool
	for _, d := range res.Degradations {
		if d.Code == "backend-unavailable" {
			sawDegradation = true
		}
	}
	if !sawDegradation {
		t.Fatalf("the failed probe must be reported: %+v", res.Degradations)
	}
}

func hasApplied(list []string, prefix string) bool {
	for _, item := range list {
		if strings.HasPrefix(item, prefix) {
			return true
		}
	}
	return false
}

func TestLinuxStrictModeScratchIsWritable(t *testing.T) {
	r := linuxRunner(t)
	root := t.TempDir()

	task, err := r.Task("strict-scratch", Policy{WorkspaceRoots: []string{root}, Mode: ModeStrict})
	if err != nil {
		t.Fatalf("Task: %v", err)
	}
	defer func() { _ = task.Close(true) }()

	// The root is read-only, but the task scratch stays writable: otherwise a
	// strict task could not run any build at all.
	res, err := task.Run(context.Background(), Request{Command: "echo tmp-ok > /tmp/strict-probe; cat /tmp/strict-probe"})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("scratch must stay writable in strict mode: %s", res.Stderr)
	}
	if !strings.Contains(string(res.Stdout), "tmp-ok") {
		t.Fatalf("stdout = %q", res.Stdout)
	}

	// The workspace root itself is still read-only.
	res, err = task.Run(context.Background(), Request{Command: "echo nope > " + filepath.Join(root, "blocked.txt")})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.ExitCode == 0 {
		t.Fatal("strict mode must keep the workspace root read-only")
	}
}

func TestLinuxNetworkIsReachable(t *testing.T) {
	// The design deliberately does not isolate the network; this test proves
	// the sandbox leaves the host network usable instead of claiming coverage.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()

	go func() {
		conn, err := listener.Accept()
		if err == nil {
			_ = conn.Close()
		}
	}()

	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatalf("split addr: %v", err)
	}

	r := linuxRunner(t)
	root := t.TempDir()
	res, err := r.RunOnce(context.Background(), Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard}, Request{
		Command: `bash -c 'exec 3<>/dev/tcp/127.0.0.1/` + port + ` && echo connected'`,
	})
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if !strings.Contains(string(res.Stdout), "connected") {
		t.Fatalf("the sandbox must not block the network: stdout=%q stderr=%q", res.Stdout, res.Stderr)
	}
	if res.Network != NetworkNotIsolated {
		t.Fatalf("network = %q", res.Network)
	}
}

func TestLinuxDeniedIsAHeuristic(t *testing.T) {
	// Denial detection matches the errno dialect, so an ordinary permission
	// error also matches. This test documents the limitation: "denied" means
	// "the output looks like a kernel denial", not "the sandbox caused it".
	r := linuxRunner(t)
	root := t.TempDir()
	locked := filepath.Join(root, "locked.txt")
	if err := os.WriteFile(locked, []byte("x"), 0o400); err != nil {
		t.Fatal(err)
	}

	res, err := r.RunOnce(context.Background(), Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard}, Request{
		Command: "echo x >> " + locked,
	})
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if res.ExitCode == 0 {
		t.Fatal("writing a 0400 file must fail")
	}
	if !res.Denied {
		t.Log("the permission error was not classified as a denial; the dialect match is implementation-specific")
	}
	if res.DenialMarker == "" {
		t.Log("no denial marker; callers must not rely on it for non-sandbox errors")
	}
}
