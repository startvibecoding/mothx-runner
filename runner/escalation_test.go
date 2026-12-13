package runner

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func approvingRunner(t *testing.T, approve bool, seen *[]EscalationRequest) *Runner {
	t.Helper()
	r, err := New(Options{
		StateDir: t.TempDir(),
		Approver: ApproverFunc(func(_ context.Context, req EscalationRequest) (bool, error) {
			if seen != nil {
				*seen = append(*seen, req)
			}
			return approve, nil
		}),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return r
}

func TestEscalationRejectsNonWiderTargets(t *testing.T) {
	var seen []EscalationRequest
	r := approvingRunner(t, true, &seen)
	root := t.TempDir()

	task, err := r.Task("task-1", Policy{WorkspaceRoots: []string{root}, Mode: ModeStrict})
	if err != nil {
		t.Fatalf("Task: %v", err)
	}
	defer func() { _ = task.Close(true) }()

	// Same mode and narrower mode are refused without asking the approver.
	for _, target := range []Mode{ModeStrict, ModeNone + "-bogus"} {
		if _, err := task.RequestEscalation(context.Background(), "echo hi", target, "needs to write a file"); err == nil {
			t.Fatalf("target %q must be refused", target)
		}
	}
	if len(seen) != 0 {
		t.Fatalf("the approver must not be asked for an invalid request, got %+v", seen)
	}

	// A strictly wider target is allowed to reach the approver.
	if _, err := task.RequestEscalation(context.Background(), "echo hi", ModeStandard, "needs to write a file"); err != nil {
		t.Fatalf("strictly wider escalation must be asked: %v", err)
	}
	if len(seen) != 1 || seen[0].TargetMode != ModeStandard || seen[0].CurrentMode != ModeStrict {
		t.Fatalf("approver saw %+v", seen)
	}
}

func TestEscalationRequiresAJustification(t *testing.T) {
	var seen []EscalationRequest
	r := approvingRunner(t, true, &seen)
	root := t.TempDir()

	task, err := r.Task("task-1", Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard})
	if err != nil {
		t.Fatalf("Task: %v", err)
	}
	defer func() { _ = task.Close(true) }()

	for _, justification := range []string{"", "   ", "short", "oneword"} {
		if _, err := task.RequestEscalation(context.Background(), "echo hi", ModeNone, justification); !errors.Is(err, ErrEscalationJustification) {
			t.Fatalf("justification %q must be refused, got %v", justification, err)
		}
	}
	if len(seen) != 0 {
		t.Fatal("the approver must not be asked without a usable justification")
	}
}

func TestEscalationNeedsAnApprover(t *testing.T) {
	r := newTestRunner(t)
	root := t.TempDir()

	task, err := r.Task("task-1", Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard})
	if err != nil {
		t.Fatalf("Task: %v", err)
	}
	defer func() { _ = task.Close(true) }()

	if _, err := task.RequestEscalation(context.Background(), "echo hi", ModeNone, "needs to install a package"); !errors.Is(err, ErrNoApprover) {
		t.Fatalf("err = %v, want ErrNoApprover", err)
	}
}

func TestRejectedEscalationKeepsTheCommandDenied(t *testing.T) {
	r := approvingRunner(t, false, nil)
	root := t.TempDir()

	task, err := r.Task("task-1", Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard})
	if err != nil {
		t.Fatalf("Task: %v", err)
	}
	defer func() { _ = task.Close(true) }()

	probe := outsideProbePath("probe")
	command := "echo hi > " + quoteProbePath(probe)
	if _, err := task.RequestEscalation(context.Background(), command, ModeNone, "needs to write outside the workspace"); !errors.Is(err, ErrEscalationRejected) {
		t.Fatalf("err = %v, want ErrEscalationRejected", err)
	}

	// The command stays denied, and the error tells the model not to work
	// around it.
	_, err = task.Run(context.Background(), Request{Command: command})
	if !errors.Is(err, ErrCommandDenied) {
		t.Fatalf("err = %v, want ErrCommandDenied", err)
	}
	if !strings.Contains(err.Error(), "stays denied") {
		t.Fatalf("error must say the command stays denied: %v", err)
	}

	// A different command is unaffected.
	if _, err := task.Run(context.Background(), Request{Command: "echo other"}); err != nil {
		t.Fatalf("an unrelated command must still run: %v", err)
	}

	// The denial survives a new process: it is persisted with the task.
	reopened, err := r.Task("task-1", Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard})
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if _, err := reopened.Run(context.Background(), Request{Command: command}); !errors.Is(err, ErrCommandDenied) {
		t.Fatalf("the denial must persist, got %v", err)
	}
}

func TestGrantIsSingleUseAndScoped(t *testing.T) {
	r := approvingRunner(t, true, nil)
	root := t.TempDir()

	task, err := r.Task("task-1", Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard})
	if err != nil {
		t.Fatalf("Task: %v", err)
	}
	defer func() { _ = task.Close(true) }()

	command := "echo hi"
	grant, err := task.RequestEscalation(context.Background(), command, ModeNone, "needs to write outside the workspace")
	if err != nil {
		t.Fatalf("RequestEscalation: %v", err)
	}
	if grant.Mode() != ModeNone || grant.Command() != command || grant.Used() {
		t.Fatalf("unexpected grant: %+v", grant)
	}

	// The grant applies to a different command: refused.
	if _, err := task.RunEscalated(context.Background(), grant, Request{Command: "echo other"}); !errors.Is(err, ErrGrantMismatch) {
		t.Fatalf("err = %v, want ErrGrantMismatch", err)
	}

	res, err := task.RunEscalated(context.Background(), grant, Request{Command: command})
	if err != nil {
		t.Fatalf("RunEscalated: %v", err)
	}
	if res.Mode != ModeNone {
		t.Fatalf("the grant must apply to this command, mode = %q", res.Mode)
	}
	if !grant.Used() {
		t.Fatal("the grant must be consumed")
	}

	// The task keeps its own mode afterwards.
	if task.Mode() != ModeStandard {
		t.Fatalf("task mode = %q, want standard", task.Mode())
	}

	// Reusing the grant is refused.
	if _, err := task.RunEscalated(context.Background(), grant, Request{Command: command}); !errors.Is(err, ErrGrantUsed) {
		t.Fatalf("err = %v, want ErrGrantUsed", err)
	}
}

func TestApproverErrorDoesNotGrant(t *testing.T) {
	r, err := New(Options{
		StateDir: t.TempDir(),
		Approver: ApproverFunc(func(context.Context, EscalationRequest) (bool, error) {
			return true, errors.New("approval service unavailable")
		}),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	root := t.TempDir()
	task, err := r.Task("task-1", Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard})
	if err != nil {
		t.Fatalf("Task: %v", err)
	}
	defer func() { _ = task.Close(true) }()

	if _, err := task.RequestEscalation(context.Background(), "echo hi", ModeNone, "needs to install a package"); err == nil {
		t.Fatal("an approver failure must not produce a grant")
	}
}

func TestDenialMarkerIsReported(t *testing.T) {
	r := newTestRunner(t)
	root := t.TempDir()

	probe := outsideProbePath("mothx-runner-marker-probe")
	res, err := r.RunOnce(context.Background(), Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard}, Request{
		Command: "echo x > " + quoteProbePath(probe),
	})
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	requireSandbox(t, res)

	if !res.Denied {
		t.Fatalf("expected a denial, stderr=%q", res.Stderr)
	}
	if res.DenialMarker != "[sandbox: denied under standard mode]" {
		t.Fatalf("denial marker = %q", res.DenialMarker)
	}
}

func TestEscalationToNoneLetsTheCommandRun(t *testing.T) {
	r := approvingRunner(t, true, nil)
	root := t.TempDir()
	outside := t.TempDir()
	target := filepath.Join(outside, "escalated.txt")
	defer os.Remove(target)

	task, err := r.Task("task-1", Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard})
	if err != nil {
		t.Fatalf("Task: %v", err)
	}
	defer func() { _ = task.Close(true) }()

	command := "echo hi > " + target
	grant, err := task.RequestEscalation(context.Background(), command, ModeNone, "needs to write outside the workspace")
	if err != nil {
		t.Fatalf("RequestEscalation: %v", err)
	}

	res, err := task.RunEscalated(context.Background(), grant, Request{Command: command})
	if err != nil {
		t.Fatalf("RunEscalated: %v", err)
	}
	if res.Enforcement != EnforcementNone {
		t.Fatalf("enforcement = %q, want none", res.Enforcement)
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatalf("the escalated command must have written the file: %v", err)
	}
}
