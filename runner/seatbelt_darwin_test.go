//go:build darwin

package runner

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func sealbeltTask(t *testing.T, policy Policy) *Task {
	t.Helper()
	r := newTestRunner(t)
	id, err := randomID("seatbelt-test")
	if err != nil {
		t.Fatalf("randomID: %v", err)
	}
	task, err := r.Task(id, policy)
	if err != nil {
		t.Fatalf("Task: %v", err)
	}
	t.Cleanup(func() { _ = task.Close(true) })
	return task
}

// outsideDir returns a user-writable directory that is NOT the per-user
// temporary directory. macOS tools need the latter in the writable set (mktemp,
// xcrun, git), so t.TempDir() is not "outside" anymore under Seatbelt.
func outsideDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/var/tmp", "mothx-outside-")
	if err != nil {
		t.Skipf("cannot create an outside directory: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestSeatbeltTMPDIRNamesWritableScratch(t *testing.T) {
	root := t.TempDir()
	task := sealbeltTask(t, Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard})

	res, err := task.Run(context.Background(), Request{Command: `printf '%s' "$TMPDIR"`})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Backend != "sandbox-exec" {
		t.Skipf("sandbox-exec is not the selected backend (%s)", res.Backend)
	}
	if got := strings.TrimSpace(string(res.Stdout)); got == "" || got == scratchMount {
		t.Fatalf("TMPDIR = %q, want the host scratch directory", got)
	}

	res, err = task.Run(context.Background(), Request{Command: `echo ok > "$TMPDIR/probe" && cat "$TMPDIR/probe"`})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("TMPDIR is not writable: exit=%d stderr=%q", res.ExitCode, res.Stderr)
	}
	if strings.TrimSpace(string(res.Stdout)) != "ok" {
		t.Fatalf("stdout = %q", res.Stdout)
	}
}

func TestSeatbeltDetectsPolicyDenialUnderZsh(t *testing.T) {
	root := t.TempDir()
	outside := outsideDir(t) // user-writable, but outside the root
	task := sealbeltTask(t, Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard})

	target := filepath.Join(outside, "escape")
	res, err := task.Run(context.Background(), Request{Command: "echo x > " + target})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Backend != "sandbox-exec" {
		t.Skipf("sandbox-exec is not the selected backend (%s)", res.Backend)
	}
	if res.ExitCode == 0 {
		t.Fatal("the write escaped the sandbox")
	}
	if !res.Denied {
		t.Fatalf("the denial was not recognised: stderr=%q", res.Stderr)
	}
	if res.LauncherFailed {
		t.Fatalf("a policy denial was reported as a launcher failure: stderr=%q", res.Stderr)
	}
}

func TestSeatbeltDenyExecIsADenialNotALauncherFailure(t *testing.T) {
	dir := t.TempDir()
	docker := filepath.Join(dir, "docker")
	if err := os.WriteFile(docker, []byte("#!/bin/sh\necho SHOULD_NOT_RUN\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)

	task := sealbeltTask(t, Policy{WorkspaceRoots: []string{dir}, Mode: ModeStandard})
	res, err := task.Run(context.Background(), Request{Argv: []string{docker}})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Backend != "sandbox-exec" {
		t.Skipf("sandbox-exec is not the selected backend (%s)", res.Backend)
	}
	if res.ExitCode == 0 {
		t.Fatal("deny-exec allowed the container binary to run")
	}
	if !res.Denied {
		t.Fatalf("deny-exec was not recognised as a denial: stderr=%q", res.Stderr)
	}
	if res.LauncherFailed {
		t.Fatalf("deny-exec was reported as a launcher failure: stderr=%q", res.Stderr)
	}
	if strings.Contains(string(res.Stdout), "SHOULD_NOT_RUN") {
		t.Fatalf("deny-exec did not stop the process: %q", res.Stdout)
	}
}

func TestSeatbeltWritableRootAndReads(t *testing.T) {
	root := t.TempDir()
	task := sealbeltTask(t, Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard})

	target := filepath.Join(root, "inside.txt")
	res, err := task.Run(context.Background(), Request{Command: fmt.Sprintf("echo ok > %s && cat %s", target, target)})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Backend != "sandbox-exec" {
		t.Skipf("sandbox-exec is not the selected backend (%s)", res.Backend)
	}
	if res.ExitCode != 0 {
		t.Fatalf("writing inside the root failed: exit=%d stderr=%q", res.ExitCode, res.Stderr)
	}
	if strings.TrimSpace(string(res.Stdout)) != "ok" {
		t.Fatalf("stdout = %q", res.Stdout)
	}

	res, err = task.Run(context.Background(), Request{Command: "cat /etc/hosts"})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("reads must stay unrestricted: %q", res.Stderr)
	}
}

func TestSeatbeltReportsTheHardlinkAliasGap(t *testing.T) {
	root := t.TempDir()
	task := sealbeltTask(t, Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard})

	res, err := task.Run(context.Background(), Request{Command: "true"})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Backend != "sandbox-exec" {
		t.Skipf("sandbox-exec is not the selected backend (%s)", res.Backend)
	}
	if res.Enforcement != EnforcementPartial {
		t.Fatalf("enforcement = %q, want partial", res.Enforcement)
	}
	found := false
	for _, gap := range res.EnforcementGaps {
		if gap == "hardlink-alias" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("hardlink-alias gap is missing: %v", res.EnforcementGaps)
	}
}

func TestSeatbeltAttributionCapturesADenial(t *testing.T) {
	root := t.TempDir()
	outside := outsideDir(t)
	task := sealbeltTask(t, Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard})

	target := filepath.Join(outside, "escape")
	res, err := task.Run(context.Background(), Request{Command: "echo x > " + target})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Backend != "sandbox-exec" {
		t.Skipf("sandbox-exec is not the selected backend (%s)", res.Backend)
	}
	if res.Attribution != "ok" {
		t.Fatalf("attribution = %q, want ok (violations=%+v)", res.Attribution, res.Violations)
	}
	if len(res.Violations) == 0 {
		t.Fatalf("denial produced no violations: stderr=%q", res.Stderr)
	}
	found := false
	for _, v := range res.Violations {
		if strings.Contains(v.Operation, "file-write") && strings.HasSuffix(v.Path, "escape") {
			found = true
			if v.Tag == "" {
				t.Fatal("violation has no command tag")
			}
			if v.Time.IsZero() {
				t.Fatal("violation has no timestamp")
			}
		}
	}
	if !found {
		t.Fatalf("no write violation for %s: %+v", target, res.Violations)
	}
}

func TestSeatbeltAttributionFiltersShellStartupNoise(t *testing.T) {
	root := t.TempDir()
	task := sealbeltTask(t, Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard})

	res, err := task.Run(context.Background(), Request{Command: "true"})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Backend != "sandbox-exec" {
		t.Skipf("sandbox-exec is not the selected backend (%s)", res.Backend)
	}
	if res.Attribution != "ok" {
		t.Fatalf("attribution = %q, want ok", res.Attribution)
	}
	if len(res.Violations) != 0 {
		t.Fatalf("shell startup noise leaked into violations: %+v", res.Violations)
	}
}

func TestSeatbeltDenyDefaultProfile(t *testing.T) {
	root := t.TempDir()
	outside := outsideDir(t)
	task := sealbeltTask(t, Policy{
		WorkspaceRoots: []string{root},
		Mode:           ModeStandard,
		Profile:        ProfileDenyDefault,
	})

	target := filepath.Join(root, "inside.txt")
	res, err := task.Run(context.Background(), Request{
		Command: fmt.Sprintf("echo ok > %s && cat %s && cat /etc/hosts >/dev/null && f=$(mktemp) && rm -f \"$f\" && echo mktemp-ok", target, target),
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Backend != "sandbox-exec" {
		t.Skipf("sandbox-exec is not the selected backend (%s)", res.Backend)
	}
	if res.Profile != ProfileDenyDefault {
		t.Fatalf("profile = %q, want deny-default", res.Profile)
	}
	if res.ExitCode != 0 {
		t.Fatalf("deny-default broke normal reads/writes: exit=%d stderr=%q", res.ExitCode, res.Stderr)
	}
	out := strings.Fields(string(res.Stdout))
	if len(out) != 2 || out[0] != "ok" || out[1] != "mktemp-ok" {
		t.Fatalf("stdout = %q, want ok + mktemp-ok", res.Stdout)
	}

	escape := filepath.Join(outside, "escape")
	res, err = task.Run(context.Background(), Request{Command: "echo x > " + escape})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.ExitCode == 0 || !res.Denied {
		t.Fatalf("deny-default allowed an outside write: exit=%d denied=%v stderr=%q", res.ExitCode, res.Denied, res.Stderr)
	}
}

func TestSeatbeltDenyDefaultBlocksSetuidExec(t *testing.T) {
	const ps = "/bin/ps"
	info, err := os.Lstat(ps)
	if err != nil || info.Mode()&os.ModeSetuid == 0 {
		t.Skip("this host has no setuid /bin/ps")
	}

	root := t.TempDir()
	task := sealbeltTask(t, Policy{
		WorkspaceRoots: []string{root},
		Mode:           ModeStandard,
		Profile:        ProfileDenyDefault,
	})
	res, err := task.Run(context.Background(), Request{Argv: []string{ps, "-ax"}})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Backend != "sandbox-exec" {
		t.Skipf("sandbox-exec is not the selected backend (%s)", res.Backend)
	}
	if res.ExitCode == 0 {
		t.Fatal("deny-default allowed a setuid binary; the profile lost its default-deny behavior")
	}
}

func TestSeatbeltCredentialMaskHidesAnOutsideFile(t *testing.T) {
	root := t.TempDir()
	outside := outsideDir(t)
	secret := filepath.Join(outside, "credentials")
	if err := os.WriteFile(secret, []byte("TOPSECRET\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	task := sealbeltTask(t, Policy{
		WorkspaceRoots: []string{root},
		Mode:           ModeStandard,
		CredentialMask: []string{secret},
	})

	res, err := task.Run(context.Background(), Request{Command: "cat " + secret + "; echo done"})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Backend != "sandbox-exec" {
		t.Skipf("sandbox-exec is not the selected backend (%s)", res.Backend)
	}
	if strings.Contains(string(res.Stdout), "TOPSECRET") {
		t.Fatalf("the masked credential was readable: %q", res.Stdout)
	}
	if !res.Denied {
		t.Fatalf("the credential read was not reported as denied: stderr=%q", res.Stderr)
	}
	if len(res.Violations) == 0 {
		t.Fatalf("the credential denial was not attributed: stderr=%q", res.Stderr)
	}
}

func TestSeatbeltDenyDefaultSessionScope(t *testing.T) {
	root := t.TempDir()
	task := sealbeltTask(t, Policy{
		WorkspaceRoots: []string{root},
		Mode:           ModeStandard,
		Scope:          ScopeSession,
		Profile:        ProfileDenyDefault,
	})

	first, err := task.Run(context.Background(), Request{Command: "export MOTHX_L2_SESSION=yes; echo ready"})
	if err != nil {
		t.Fatalf("first Run: %v", err)
	}
	if first.Backend != "sandbox-exec" {
		t.Skipf("sandbox-exec is not the selected backend (%s)", first.Backend)
	}
	if first.Scope != ScopeSession || first.Profile != ProfileDenyDefault {
		t.Fatalf("scope/profile = %q/%q", first.Scope, first.Profile)
	}
	second, err := task.Run(context.Background(), Request{Command: `echo "${MOTHX_L2_SESSION:-unset}"`})
	if err != nil {
		t.Fatalf("second Run: %v", err)
	}
	if got := strings.TrimSpace(string(second.Stdout)); got != "yes" {
		t.Fatalf("deny-default session did not persist state: %q", got)
	}
}
