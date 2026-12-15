//go:build !windows

package runner

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func virtualTask(t *testing.T, r *Runner, p Policy) *Task {
	t.Helper()
	id := "virtual-" + strings.ReplaceAll(t.Name(), "/", "-")
	task, err := r.Task(id, p)
	if err != nil {
		t.Fatalf("Task: %v", err)
	}
	t.Cleanup(func() { _ = task.Close(true) })
	return task
}

func TestVirtualReadWriteInsideRoot(t *testing.T) {
	r := newTestRunner(t)
	root := workspaceRoot(t)
	task := virtualTask(t, r, Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard, VirtualCommands: true})

	target := filepath.Join(root, "virtual.txt")
	data := []byte("hello from the sandbox\n")
	res, err := task.VirtualWrite(context.Background(), target, data)
	if err != nil {
		t.Fatalf("VirtualWrite: %v", err)
	}
	if res.ExitCode != 0 || res.Denied {
		t.Fatalf("write failed: exit=%d denied=%v stderr=%q", res.ExitCode, res.Denied, res.Stderr)
	}
	info, err := os.Stat(target)
	if err != nil || info.Size() != int64(len(data)) {
		t.Fatalf("file on host is wrong: %v %+v", err, info)
	}

	vr, err := task.VirtualRead(context.Background(), target)
	if err != nil {
		t.Fatalf("VirtualRead: %v", err)
	}
	if vr.Result.ExitCode != 0 || vr.Result.Denied {
		t.Fatalf("read failed: exit=%d denied=%v stderr=%q", vr.Result.ExitCode, vr.Result.Denied, vr.Result.Stderr)
	}
	if string(vr.Data) != string(data) {
		t.Fatalf("read data = %q, want %q", vr.Data, data)
	}
}

func TestVirtualWriteObeysTheWriteScope(t *testing.T) {
	r := newTestRunner(t)
	root := workspaceRoot(t)
	task := virtualTask(t, r, Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard, VirtualCommands: true})

	outside := "/etc/mothx-virtual-escape"
	res, err := task.VirtualWrite(context.Background(), outside, []byte("escape\n"))
	if err != nil {
		t.Fatalf("VirtualWrite: %v", err)
	}
	if res.Backend == "none" || res.Enforcement == EnforcementNone {
		t.Skip("no enforcing backend on this host")
	}
	if res.ExitCode == 0 || !res.Denied {
		t.Fatalf("outside write was not denied: exit=%d denied=%v stderr=%q", res.ExitCode, res.Denied, res.Stderr)
	}
	if _, err := os.Stat(outside); err == nil {
		_ = os.Remove(outside)
		t.Fatal("the virtual write escaped the sandbox")
	}
}

func TestVirtualReadIsSubjectToMaskEntries(t *testing.T) {
	r := newTestRunner(t)
	root := workspaceRoot(t)
	secretDir := filepath.Join(root, "credential-dir")
	secret := filepath.Join(secretDir, "credential-secret")
	if err := os.MkdirAll(secretDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secret, []byte("TOPSECRET\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	task := virtualTask(t, r, Policy{
		WorkspaceRoots:  []string{root},
		Mode:            ModeStandard,
		VirtualCommands: true,
		CredentialMask:  []string{secretDir},
	})

	vr, err := task.VirtualRead(context.Background(), secret)
	if err != nil {
		t.Fatalf("VirtualRead: %v", err)
	}
	if vr.Result.Enforcement == EnforcementNone || gapsContain(vr.Result.EnforcementGaps, "deny") {
		t.Skipf("the selected backend cannot enforce mask entries: backend=%s gaps=%v", vr.Result.Backend, vr.Result.EnforcementGaps)
	}
	if strings.Contains(string(vr.Data), "TOPSECRET") {
		t.Fatalf("masked credential was readable: %q", vr.Data)
	}
	if vr.Result.ExitCode == 0 {
		t.Fatalf("masked read unexpectedly succeeded: stdout=%q", vr.Result.Stdout)
	}
}

func TestVirtualPathsAreNotShellInterpolated(t *testing.T) {
	r := newTestRunner(t)
	root := workspaceRoot(t)
	task := virtualTask(t, r, Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard, VirtualCommands: true})

	name := `we"ird ' $(touch should-not-exist) name.txt`
	target := filepath.Join(root, name)
	res, err := task.VirtualWrite(context.Background(), target, []byte("ok"))
	if err != nil {
		t.Fatalf("VirtualWrite: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("write failed: %q", res.Stderr)
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatalf("file name was mangled: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "should-not-exist")); err == nil {
		t.Fatal("the path was interpolated into shell text")
	}
}

func gapsContain(gaps []string, want string) bool {
	for _, gap := range gaps {
		if gap == want || gap == want+"-entries" {
			return true
		}
	}
	return false
}

func TestVirtualCommandsAreOptInAndCommandScope(t *testing.T) {
	r := newTestRunner(t)
	root := workspaceRoot(t)

	disabled, err := r.Task("virtual-disabled", Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard})
	if err != nil {
		t.Fatalf("Task: %v", err)
	}
	t.Cleanup(func() { _ = disabled.Close(true) })
	if _, err := disabled.VirtualRead(context.Background(), filepath.Join(root, "x")); !errors.Is(err, ErrVirtualCommandsDisabled) {
		t.Fatalf("disabled virtual commands: %v", err)
	}

	session, err := r.Task("virtual-session", Policy{
		WorkspaceRoots:  []string{root},
		Mode:            ModeStandard,
		Scope:           ScopeSession,
		VirtualCommands: true,
	})
	if err != nil {
		t.Fatalf("Task: %v", err)
	}
	t.Cleanup(func() { _ = session.Close(true) })
	if _, err := session.VirtualRead(context.Background(), filepath.Join(root, "x")); err == nil {
		t.Fatal("virtual commands must reject session scope")
	}
}
