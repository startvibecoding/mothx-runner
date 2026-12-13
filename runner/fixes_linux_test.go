//go:build linux

package runner

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLinuxSymlinkedGitIsProtected(t *testing.T) {
	r := linuxRunner(t)
	root := t.TempDir()

	// A repository whose .git is a symlink to a directory inside the root:
	// writes through the symlink must still be blocked.
	realGit := filepath.Join(root, "realgit")
	if err := os.MkdirAll(filepath.Join(realGit, "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(realGit, "config")
	if err := os.WriteFile(config, []byte("orig\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realGit, filepath.Join(root, ".git")); err != nil {
		t.Skipf("symlinks unsupported: %v", err)
	}

	res, err := r.RunOnce(context.Background(), Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard}, Request{
		Command: "echo hacked >> " + filepath.Join(root, ".git", "config"),
	})
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if res.ExitCode == 0 {
		t.Fatalf("writing through a symlinked .git must be denied: %+v", res)
	}
	content, err := os.ReadFile(config)
	if err != nil || string(content) != "orig\n" {
		t.Fatalf("the symlink target changed: %q (%v)", content, err)
	}
}

func TestLinuxTaskPolicyMismatchAndReset(t *testing.T) {
	r := linuxRunner(t)
	first := t.TempDir()
	second := t.TempDir()

	if _, err := r.Task("policy-task", Policy{WorkspaceRoots: []string{first}, Mode: ModeStandard}); err != nil {
		t.Fatalf("Task: %v", err)
	}

	// Reusing the id with different roots must be refused instead of silently
	// changing the boundary.
	if _, err := r.Task("policy-task", Policy{WorkspaceRoots: []string{second}, Mode: ModeStandard}); !errors.Is(err, ErrTaskPolicyMismatch) {
		t.Fatalf("err = %v, want ErrTaskPolicyMismatch", err)
	}

	// The same policy keeps working.
	if _, err := r.Task("policy-task", Policy{WorkspaceRoots: []string{first}, Mode: ModeStandard}); err != nil {
		t.Fatalf("reopening with the same policy must work: %v", err)
	}

	// Deleting the task allows a new policy.
	if err := r.DeleteTask("policy-task"); err != nil {
		t.Fatalf("DeleteTask: %v", err)
	}
	task, err := r.Task("policy-task", Policy{WorkspaceRoots: []string{second}, Mode: ModeStandard})
	if err != nil {
		t.Fatalf("Task after reset: %v", err)
	}
	defer func() { _ = task.Close(true) }()
}

func TestLinuxModeNoneIgnoresFailRequire(t *testing.T) {
	r := linuxRunner(t)
	root := t.TempDir()

	// Mode none explicitly asks for "no sandbox"; requiring enforcement is
	// contradictory, and the explicit mode wins.
	res, err := r.RunOnce(context.Background(), Policy{
		WorkspaceRoots: []string{root},
		Mode:           ModeNone,
		FailMode:       FailRequire,
	}, Request{Command: "echo hi"})
	if err != nil {
		t.Fatalf("mode none must run: %v", err)
	}
	if res.Backend != "none" || res.Enforcement != EnforcementNone {
		t.Fatalf("backend = %q enforcement = %q, want none/none", res.Backend, res.Enforcement)
	}
}

func TestLinuxTMPDIRIsSandboxed(t *testing.T) {
	r := linuxRunner(t)
	root := t.TempDir()

	task, err := r.Task("tmpdir-task", Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard})
	if err != nil {
		t.Fatalf("Task: %v", err)
	}
	defer func() { _ = task.Close(true) }()

	// Serial commands share the task scratch directory.
	res, err := task.Run(context.Background(), Request{Command: "echo $TMPDIR"})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if strings.TrimSpace(string(res.Stdout)) != "/tmp" {
		t.Fatalf("TMPDIR = %q, want /tmp", res.Stdout)
	}

	// A concurrent command gets a private subdirectory instead.
	job, err := task.Start(context.Background(), Request{Command: "sleep 2"})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer job.Kill()

	first, err := task.Run(context.Background(), Request{Command: "echo $TMPDIR"})
	if err != nil {
		t.Fatalf("concurrent Run: %v", err)
	}
	second, err := task.Run(context.Background(), Request{Command: "echo $TMPDIR"})
	if err != nil {
		t.Fatalf("second concurrent Run: %v", err)
	}

	firstDir := strings.TrimSpace(string(first.Stdout))
	secondDir := strings.TrimSpace(string(second.Stdout))
	if !strings.HasPrefix(firstDir, "/tmp/cmd-") || !strings.HasPrefix(secondDir, "/tmp/cmd-") {
		t.Fatalf("concurrent TMPDIRs = %q, %q; want private /tmp/cmd-* paths", firstDir, secondDir)
	}
	if firstDir == secondDir {
		t.Fatalf("concurrent commands share a private TMPDIR: %q", firstDir)
	}

	// The private directories really exist inside the task scratch.
	for _, dir := range []string{firstDir, secondDir} {
		hostPath := filepath.Join(task.Scratch(), strings.TrimPrefix(dir, "/tmp/"))
		if _, err := os.Stat(hostPath); err != nil {
			t.Fatalf("private temp dir %s missing on the host: %v", hostPath, err)
		}
	}

	job.Kill()
	job.Wait()

	// After the commands are gone, the serial path is back.
	res, err = task.Run(context.Background(), Request{Command: "echo $TMPDIR"})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if strings.TrimSpace(string(res.Stdout)) != "/tmp" {
		t.Fatalf("TMPDIR after concurrency = %q, want /tmp", res.Stdout)
	}
}

func TestLinuxResetFlagPath(t *testing.T) {
	// The CLI --reset path is DeleteTask; verify the state is really gone so
	// that a new policy can be used.
	r := linuxRunner(t)
	root := t.TempDir()
	if _, err := r.Task("reset-me", Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard}); err != nil {
		t.Fatalf("Task: %v", err)
	}
	if err := r.DeleteTask("reset-me"); err != nil {
		t.Fatalf("DeleteTask: %v", err)
	}

	// A second task with the same id starts from scratch.
	task, err := r.Task("reset-me", Policy{WorkspaceRoots: []string{root}, Mode: ModeStrict})
	if err != nil {
		t.Fatalf("Task after reset: %v", err)
	}
	defer func() { _ = task.Close(true) }()
	if task.Mode() != ModeStrict {
		t.Fatalf("mode = %q, want strict", task.Mode())
	}

}
