package runner

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/startvibecoding/mothx-runner/internal/audit"
)

type recordingAuditor struct {
	mu      sync.Mutex
	records []audit.Record
}

func (a *recordingAuditor) Record(rec audit.Record) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.records = append(a.records, rec)
}

func (a *recordingAuditor) all() []audit.Record {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]audit.Record{}, a.records...)
}

func TestAuditRecordsEveryCommand(t *testing.T) {
	sink := &recordingAuditor{}
	r, err := New(Options{StateDir: t.TempDir(), Auditor: sink})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	root := t.TempDir()

	task, err := r.Task("task-1", Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard})
	if err != nil {
		t.Fatalf("Task: %v", err)
	}
	defer func() { _ = task.Close(true) }()

	if _, err := task.Run(context.Background(), Request{
		Command: "echo hi",
		Env:     map[string]string{"MOTHX_SECRET": "do-not-log"},
	}); err != nil {
		t.Fatalf("Run: %v", err)
	}

	job, err := task.Start(context.Background(), Request{Command: "echo async"})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	job.Wait()

	records := sink.all()
	if len(records) != 2 {
		t.Fatalf("recorded %d commands, want 2", len(records))
	}

	first := records[0]
	if first.Command != "echo hi" || first.TaskID != "task-1" {
		t.Fatalf("record = %+v", first)
	}
	if first.Backend == "" || first.Network != NetworkNotIsolated {
		t.Fatalf("record must state the backend and the network fact: %+v", first)
	}
	if len(first.WritableRoots) == 0 {
		t.Fatal("record must list the writable roots")
	}

	// Environment values must never be recorded, only names.
	var sawKey bool
	for _, key := range first.EnvKeys {
		if key == "MOTHX_SECRET" {
			sawKey = true
		}
		if strings.Contains(key, "do-not-log") {
			t.Fatalf("an environment value leaked into the record: %q", key)
		}
	}
	if !sawKey {
		t.Fatalf("the environment key must be recorded: %v", first.EnvKeys)
	}
	for _, record := range records {
		if strings.Contains(record.Command, "do-not-log") {
			t.Fatal("an environment value leaked into the command field")
		}
	}
}

func TestAuditRecordsDenials(t *testing.T) {
	sink := &recordingAuditor{}
	r, err := New(Options{StateDir: t.TempDir(), Auditor: sink})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	root := t.TempDir()

	probe := outsideProbePath("mothx-runner-audit-probe")
	res, err := r.RunOnce(context.Background(), Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard}, Request{
		Command: "echo x > " + quoteProbePath(probe),
	})
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	requireSandbox(t, res)

	records := sink.all()
	if len(records) != 1 {
		t.Fatalf("recorded %d commands, want 1", len(records))
	}
	if !records[0].Denied {
		t.Fatalf("the denial must be audited: %+v", records[0])
	}
	if records[0].ExitCode == 0 {
		t.Fatalf("record = %+v", records[0])
	}
}

func TestAuditIsOptional(t *testing.T) {
	r := newTestRunner(t)
	root := t.TempDir()

	// No auditor configured: running must still work.
	if _, err := r.RunOnce(context.Background(), Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard}, Request{
		Command: "echo hi",
	}); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
}
