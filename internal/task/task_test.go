package task

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/startvibecoding/mothx-runner/internal/model"
	"github.com/startvibecoding/mothx-runner/internal/policy"
)

func mustCanonical(t *testing.T, path string) string {
	t.Helper()
	canonical, err := policy.Canonical(path)
	if err != nil {
		t.Fatalf("Canonical(%q): %v", path, err)
	}
	return canonical
}

func newTask(t *testing.T, stateDir, id string, in policy.Input) *Task {
	t.Helper()
	task, err := Open(stateDir, id)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := task.Init(in); err != nil {
		t.Fatalf("Init: %v", err)
	}
	return task
}

func TestValidateIDRejectsTraversal(t *testing.T) {
	for _, id := range []string{"", "../escape", "a/b", "with space", "-leading"} {
		if err := ValidateID(id); err == nil {
			t.Errorf("id %q must be rejected", id)
		}
	}
	for _, id := range []string{"task-1", "a.b_c", "T"} {
		if err := ValidateID(id); err != nil {
			t.Errorf("id %q must be accepted: %v", id, err)
		}
	}
}

func TestInitCreatesDirectoriesAndPersistsState(t *testing.T) {
	stateDir := t.TempDir()
	root := t.TempDir()

	task := newTask(t, stateDir, "task-1", policy.Input{
		Mode:           model.ModeStandard,
		WorkspaceRoots: []string{root},
		Env:            map[string]string{"A": "1"},
	})

	for _, dir := range []string{task.Dir(), task.Scratch()} {
		info, err := os.Stat(dir)
		if err != nil || !info.IsDir() {
			t.Fatalf("expected directory %s: %v", dir, err)
		}
	}
	if _, err := os.Stat(filepath.Join(task.Dir(), "task.json")); err != nil {
		t.Fatalf("state file missing: %v", err)
	}
	if task.Mode() != model.ModeStandard {
		t.Fatalf("mode = %q", task.Mode())
	}
}

func TestReopenLoadsTheSameContext(t *testing.T) {
	stateDir := t.TempDir()
	root := t.TempDir()

	created := newTask(t, stateDir, "task-1", policy.Input{
		Mode:           model.ModeStandard,
		WorkspaceRoots: []string{root},
	})
	scratch := created.Scratch()

	reopened, err := Open(stateDir, "task-1")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if reopened.Scratch() != scratch {
		t.Fatalf("scratch = %q, want %q", reopened.Scratch(), scratch)
	}
	if reopened.State().Mode != model.ModeStandard {
		t.Fatalf("mode = %q", reopened.State().Mode)
	}
}

func TestInitTwiceIsRejected(t *testing.T) {
	stateDir := t.TempDir()
	root := t.TempDir()
	task := newTask(t, stateDir, "task-1", policy.Input{Mode: model.ModeStandard, WorkspaceRoots: []string{root}})

	if _, err := task.Init(policy.Input{Mode: model.ModeStandard, WorkspaceRoots: []string{root}}); err == nil {
		t.Fatal("re-initialising an existing task must fail")
	}
}

func TestInitRejectsInvalidPolicyAndLeavesNothingBehind(t *testing.T) {
	stateDir := t.TempDir()
	task, err := Open(stateDir, "task-1")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := task.Init(policy.Input{Mode: model.ModeStandard}); err == nil {
		t.Fatal("a policy without workspace roots must be rejected")
	}
	if _, err := os.Stat(filepath.Join(task.Dir(), "task.json")); !os.IsNotExist(err) {
		t.Fatal("a failed init must not persist state")
	}
}

func TestMutationsPersist(t *testing.T) {
	stateDir := t.TempDir()
	root := t.TempDir()
	task := newTask(t, stateDir, "task-1", policy.Input{Mode: model.ModeStandard, WorkspaceRoots: []string{root}})

	if err := task.SetMode(model.ModeStrict); err != nil {
		t.Fatalf("SetMode: %v", err)
	}
	if err := task.SetCwd(root); err != nil {
		t.Fatalf("SetCwd: %v", err)
	}
	if err := task.SetEnv(map[string]string{"B": "2"}); err != nil {
		t.Fatalf("SetEnv: %v", err)
	}
	if err := task.SetMode(model.Mode("bogus")); err == nil {
		t.Fatal("an invalid mode must be rejected")
	}

	reopened, err := Open(stateDir, "task-1")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	state := reopened.State()
	if state.Mode != model.ModeStrict {
		t.Fatalf("mode = %q, want strict", state.Mode)
	}
	if state.Env["B"] != "2" {
		t.Fatalf("env = %v", state.Env)
	}
	if state.Cwd != mustCanonical(t, root) {
		t.Fatalf("cwd = %q, want %q", state.Cwd, root)
	}
}

func TestPolicyInputRoundTrip(t *testing.T) {
	stateDir := t.TempDir()
	root := t.TempDir()
	task := newTask(t, stateDir, "task-1", policy.Input{
		Mode:           model.ModeStandard,
		Profile:        model.ProfileDenyDefault,
		WorkspaceRoots: []string{root},
		ExtraWritable:  []string{root},
	})

	in := task.PolicyInput()
	if in.Profile != model.ProfileDenyDefault {
		t.Fatalf("profile = %q, want deny-default", in.Profile)
	}
	if len(in.WorkspaceRoots) != 1 || in.WorkspaceRoots[0] != mustCanonical(t, root) {
		t.Fatalf("workspace roots = %v", in.WorkspaceRoots)
	}
	if in.ScratchDir != task.Scratch() {
		t.Fatalf("scratch = %q, want %q", in.ScratchDir, task.Scratch())
	}
	if _, err := policy.Normalize(in); err != nil {
		t.Fatalf("the persisted policy must still normalise: %v", err)
	}
}

func TestCloseRemovesOnlyWhenAsked(t *testing.T) {
	stateDir := t.TempDir()
	root := t.TempDir()
	task := newTask(t, stateDir, "task-1", policy.Input{Mode: model.ModeStandard, WorkspaceRoots: []string{root}})

	reopened, err := Open(stateDir, "task-1")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := reopened.Close(false); err != nil {
		t.Fatalf("Close(false): %v", err)
	}
	if _, err := os.Stat(task.Dir()); err != nil {
		t.Fatalf("a loaded task must survive Close(false): %v", err)
	}
	if err := reopened.Close(true); err != nil {
		t.Fatalf("Close(true): %v", err)
	}
	if _, err := os.Stat(task.Dir()); !os.IsNotExist(err) {
		t.Fatal("Close(true) must remove the task directory")
	}
}

func TestListAndSweep(t *testing.T) {
	stateDir := t.TempDir()
	root := t.TempDir()

	for _, id := range []string{"task-a", "task-b"} {
		newTask(t, stateDir, id, policy.Input{Mode: model.ModeStandard, WorkspaceRoots: []string{root}})
	}
	// A directory without state is not a task.
	if err := os.MkdirAll(filepath.Join(stateDir, "tasks", "not-a-task"), 0o700); err != nil {
		t.Fatal(err)
	}

	ids, err := List(stateDir)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(ids) != 2 || ids[0] != "task-a" || ids[1] != "task-b" {
		t.Fatalf("ids = %v", ids)
	}

	removed, err := Sweep(stateDir, time.Hour, time.Now().Add(2*time.Hour))
	if err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	if removed != 2 {
		t.Fatalf("removed = %d, want 2", removed)
	}
	if ids, _ := List(stateDir); len(ids) != 0 {
		t.Fatalf("tasks after sweep = %v", ids)
	}

	if removed, err := Sweep(stateDir, time.Hour, time.Now()); err != nil || removed != 0 {
		t.Fatalf("sweeping fresh tasks must remove nothing (removed=%d, err=%v)", removed, err)
	}
}

func TestResidualBytes(t *testing.T) {
	stateDir := t.TempDir()
	root := t.TempDir()
	task := newTask(t, stateDir, "task-1", policy.Input{Mode: model.ModeStandard, WorkspaceRoots: []string{root}})

	if err := os.WriteFile(filepath.Join(task.Scratch(), "blob"), make([]byte, 2048), 0o600); err != nil {
		t.Fatal(err)
	}
	size, err := ResidualBytes(stateDir)
	if err != nil {
		t.Fatalf("ResidualBytes: %v", err)
	}
	if size < 2048 {
		t.Fatalf("residual = %d bytes, want at least the blob size", size)
	}
}

func TestSanitizeID(t *testing.T) {
	if got, ok := SanitizeID("  task-1 "); !ok || got != "task-1" {
		t.Fatalf("SanitizeID = (%q, %v)", got, ok)
	}
	if _, ok := SanitizeID("../x"); ok {
		t.Fatal("traversal must not sanitize into a valid id")
	}
}

func TestDeniedCommandsArePersistedAndCleared(t *testing.T) {
	stateDir := t.TempDir()
	root := t.TempDir()
	task := newTask(t, stateDir, "task-1", policy.Input{Mode: model.ModeStandard, WorkspaceRoots: []string{root}})

	if task.IsCommandDenied("echo hi") {
		t.Fatal("a fresh task denies nothing")
	}
	if err := task.MarkCommandDenied("echo hi"); err != nil {
		t.Fatalf("MarkCommandDenied: %v", err)
	}
	if !task.IsCommandDenied("echo hi") {
		t.Fatal("the command must be denied")
	}
	if err := task.MarkCommandDenied("echo hi"); err != nil {
		t.Fatalf("marking twice must be idempotent: %v", err)
	}
	if got := len(task.State().DeniedCommands); got != 1 {
		t.Fatalf("denied commands = %d, want 1", got)
	}
	if err := task.MarkCommandDenied(""); err == nil {
		t.Fatal("an empty command must be rejected")
	}

	reopened, err := Open(stateDir, "task-1")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !reopened.IsCommandDenied("echo hi") {
		t.Fatal("the denial must survive a new process")
	}

	if err := reopened.ClearCommandDenied("echo hi"); err != nil {
		t.Fatalf("ClearCommandDenied: %v", err)
	}
	if reopened.IsCommandDenied("echo hi") {
		t.Fatal("the denial must be lifted")
	}
	if err := reopened.ClearCommandDenied("echo hi"); err != nil {
		t.Fatalf("clearing twice must be a no-op: %v", err)
	}
}

func TestDeniedCommandsAreBounded(t *testing.T) {
	stateDir := t.TempDir()
	root := t.TempDir()
	task := newTask(t, stateDir, "task-1", policy.Input{Mode: model.ModeStandard, WorkspaceRoots: []string{root}})

	for i := 0; i < maxDeniedCommands+10; i++ {
		if err := task.MarkCommandDenied(fmt.Sprintf("cmd-%d", i)); err != nil {
			t.Fatalf("MarkCommandDenied: %v", err)
		}
	}
	if got := len(task.State().DeniedCommands); got != maxDeniedCommands {
		t.Fatalf("denied commands = %d, want %d", got, maxDeniedCommands)
	}
	if task.IsCommandDenied("cmd-0") {
		t.Fatal("the oldest denials must be dropped")
	}
	if !task.IsCommandDenied(fmt.Sprintf("cmd-%d", maxDeniedCommands+9)) {
		t.Fatal("the newest denial must be kept")
	}
}

func TestActiveCommandTracking(t *testing.T) {
	stateDir := t.TempDir()
	root := t.TempDir()
	task := newTask(t, stateDir, "task-1", policy.Input{Mode: model.ModeStandard, WorkspaceRoots: []string{root}})

	if task.ActiveCommands() != 0 {
		t.Fatalf("active = %d, want 0", task.ActiveCommands())
	}
	if concurrent := task.BeginCommand(); concurrent {
		t.Fatal("the first command must not look concurrent")
	}
	if concurrent := task.BeginCommand(); !concurrent {
		t.Fatal("the second command must look concurrent")
	}
	if task.ActiveCommands() != 2 {
		t.Fatalf("active = %d, want 2", task.ActiveCommands())
	}

	task.EndCommand()
	task.EndCommand()
	if task.ActiveCommands() != 0 {
		t.Fatalf("active = %d, want 0", task.ActiveCommands())
	}
	// Extra EndCommand calls must not underflow.
	task.EndCommand()
	if task.ActiveCommands() != 0 {
		t.Fatalf("active = %d after extra EndCommand, want 0", task.ActiveCommands())
	}
}
