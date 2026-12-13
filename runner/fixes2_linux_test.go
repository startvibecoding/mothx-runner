//go:build linux

package runner

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	taskpkg "github.com/startvibecoding/mothx-runner/internal/task"
)

func TestLinuxCloseRefusesBusyTask(t *testing.T) {
	r := linuxRunner(t)
	root := t.TempDir()

	task, err := r.Task("busy-task", Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard})
	if err != nil {
		t.Fatalf("Task: %v", err)
	}

	job, err := task.Start(context.Background(), Request{Command: "sleep 5"})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}

	if err := task.Close(true); !errors.Is(err, taskpkg.ErrBusy) {
		t.Fatalf("Close(true) on a busy task = %v, want ErrBusy", err)
	}
	if err := task.Close(false); !errors.Is(err, taskpkg.ErrBusy) {
		t.Fatalf("Close(false) on a busy task = %v, want ErrBusy", err)
	}
	if err := r.DeleteTask("busy-task"); !errors.Is(err, taskpkg.ErrBusy) {
		t.Fatalf("DeleteTask on a busy task = %v, want ErrBusy", err)
	}
	if task.ActiveCommands() != 1 {
		t.Fatalf("active = %d, want 1", task.ActiveCommands())
	}

	job.Kill()
	job.Wait()

	if task.ActiveCommands() != 0 {
		t.Fatalf("active after wait = %d, want 0", task.ActiveCommands())
	}
	if err := task.Close(true); err != nil {
		t.Fatalf("Close after the job finished: %v", err)
	}
}

func TestLinuxStartEscalated(t *testing.T) {
	r := approvingRunner(t, true, nil)
	root := t.TempDir()
	outside := outsideDir(t)
	target := filepath.Join(outside, "async-escalated.txt")
	defer os.Remove(target)

	task, err := r.Task("async-escalation", Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard})
	if err != nil {
		t.Fatalf("Task: %v", err)
	}
	defer func() { _ = task.Close(true) }()

	command := "echo async > " + target
	grant, err := task.RequestEscalation(context.Background(), command, ModeNone, "needs to write outside the workspace")
	if err != nil {
		t.Fatalf("RequestEscalation: %v", err)
	}

	job, err := task.StartEscalated(context.Background(), grant, Request{Command: command})
	if err != nil {
		t.Fatalf("StartEscalated: %v", err)
	}
	res := job.Wait()
	if res.Enforcement != EnforcementNone {
		t.Fatalf("enforcement = %q, want none", res.Enforcement)
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatalf("the escalated job must have written the file: %v", err)
	}

	// The grant is single use, also for the async path.
	if _, err := task.StartEscalated(context.Background(), grant, Request{Command: command}); !errors.Is(err, ErrGrantUsed) {
		t.Fatalf("reusing the grant = %v, want ErrGrantUsed", err)
	}
}

func TestLinuxSweepTasks(t *testing.T) {
	r := linuxRunner(t)
	root := t.TempDir()

	task, err := r.Task("sweep-me", Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard})
	if err != nil {
		t.Fatalf("Task: %v", err)
	}
	dir := filepath.Join(r.StateDir(), "tasks", "sweep-me")
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("task dir missing: %v", err)
	}

	time.Sleep(20 * time.Millisecond)
	removed, err := r.SweepTasks(time.Millisecond)
	if err != nil {
		t.Fatalf("SweepTasks: %v", err)
	}
	if removed != 1 {
		t.Fatalf("removed = %d, want 1", removed)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("the task directory survived the sweep: %v", err)
	}

	if _, err := r.SweepTasks(0); err == nil {
		t.Fatal("a non-positive age must be rejected")
	}

	// The task handle is still usable in memory; it will simply fail to find
	// its state on the next reopen, which is the expected outcome of a sweep.
	_ = task.Close(false)
}

func TestLinuxAuditRecordsLaunchFailures(t *testing.T) {
	sink := &recordingAuditor{}
	r, err := New(Options{StateDir: t.TempDir(), Auditor: sink})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	root := t.TempDir()

	task, err := r.Task("audit-failure", Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard})
	if err != nil {
		t.Fatalf("Task: %v", err)
	}
	defer func() { _ = task.Close(true) }()

	// A work directory outside the writable roots fails before the process
	// starts; that must still be audited.
	if _, err := task.Run(context.Background(), Request{Command: "echo hi", WorkDir: outsideDir(t)}); err == nil {
		t.Fatal("expected a work directory rejection")
	}

	records := sink.all()
	if len(records) != 1 {
		t.Fatalf("recorded %d commands, want 1", len(records))
	}
	if records[0].Reason != TermLaunchFailed || !records[0].LauncherFailed {
		t.Fatalf("record = %+v", records[0])
	}
	if !strings.Contains(records[0].LaunchError, "outside every workspace root") {
		t.Fatalf("launch error not recorded: %+v", records[0])
	}
}

func TestLinuxPendingJobsAreVisible(t *testing.T) {
	r := linuxRunner(t)
	root := t.TempDir()
	task, err := r.Task("pending-jobs", Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard})
	if err != nil {
		t.Fatalf("Task: %v", err)
	}
	defer func() { _ = task.Close(true) }()

	if task.ActiveCommands() != 0 {
		t.Fatalf("active = %d, want 0", task.ActiveCommands())
	}
	job, err := task.Start(context.Background(), Request{Command: "sleep 1"})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if task.ActiveCommands() != 1 {
		t.Fatalf("active = %d, want 1 while a job runs", task.ActiveCommands())
	}
	job.Kill()
	job.Wait()
	if task.ActiveCommands() != 0 {
		t.Fatalf("active = %d after the job ended", task.ActiveCommands())
	}
}
