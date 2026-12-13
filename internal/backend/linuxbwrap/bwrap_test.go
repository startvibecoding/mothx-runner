//go:build linux

package linuxbwrap

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/startvibecoding/mothx-runner/internal/confine"
	"github.com/startvibecoding/mothx-runner/internal/model"
	"github.com/startvibecoding/mothx-runner/internal/policy"
)

func mustIR(t *testing.T, in policy.Input) *policy.IR {
	t.Helper()
	ir, err := policy.Normalize(in)
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	return ir
}

func TestMountsBindWritableRootsAndScratch(t *testing.T) {
	root := t.TempDir()
	scratch := t.TempDir()

	ir := mustIR(t, policy.Input{
		Mode:           model.ModeStandard,
		WorkspaceRoots: []string{root},
		ScratchDir:     scratch,
	})
	b := New("")

	plan, err := b.Mounts(ir, nil)
	if err != nil {
		t.Fatalf("Mounts: %v", err)
	}

	var sawRoot, sawScratch bool
	for _, entry := range plan {
		if strings.Contains(entry, root) && strings.HasPrefix(entry, "bind ") {
			sawRoot = true
		}
		if strings.HasSuffix(entry, "-> /tmp") && strings.HasPrefix(entry, "bind ") {
			sawScratch = true
		}
	}
	if !sawRoot {
		t.Fatalf("workspace root must be bound writable: %v", plan)
	}
	if !sawScratch {
		t.Fatalf("scratch must be bound at /tmp: %v", plan)
	}
}

func TestMountsApplyDenyAfterTheRootThatContainsThem(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, ".git", "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".git", "config"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	ir := mustIR(t, policy.Input{Mode: model.ModeStandard, WorkspaceRoots: []string{root}})
	deny, _ := policy.ForcedDeny(ir)
	b := New("")

	plan, err := b.Mounts(ir, deny)
	if err != nil {
		t.Fatalf("Mounts: %v", err)
	}

	rootIndex, denyIndex := -1, -1
	for i, entry := range plan {
		if strings.HasPrefix(entry, "bind "+root+" -> "+root) {
			rootIndex = i
		}
		if strings.Contains(entry, filepath.Join(root, ".git", "config")) && strings.HasPrefix(entry, "ro-bind ") {
			denyIndex = i
		}
	}
	if rootIndex < 0 || denyIndex < 0 {
		t.Fatalf("expected both mounts in %v", plan)
	}
	if denyIndex < rootIndex {
		t.Fatalf("the deny override must come after the writable root: %v", plan)
	}
}

func TestMountsMaskSockets(t *testing.T) {
	root := t.TempDir()
	socket := filepath.Join(root, "docker.sock")
	if err := os.WriteFile(socket, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	ir := mustIR(t, policy.Input{Mode: model.ModeStandard, WorkspaceRoots: []string{root}})
	deny := []policy.DenyEntry{{Path: socket, Logical: socket, Disposition: policy.DispMask, Category: policy.CategoryChannel}}
	b := New("")

	plan, err := b.Mounts(ir, deny)
	if err != nil {
		t.Fatalf("Mounts: %v", err)
	}
	if !containsLine(plan, "mask-file /dev/null -> "+socket) {
		t.Fatalf("a masked file must be covered by /dev/null: %v", plan)
	}
}

func TestMountsReportDenyExecGap(t *testing.T) {
	root := t.TempDir()
	ir := mustIR(t, policy.Input{Mode: model.ModeStandard, WorkspaceRoots: []string{root}})
	b := New("")

	conf, err := b.Confine(context.Background(), confine.Request{
		IR:   ir,
		Deny: []policy.DenyEntry{{Path: filepath.Join(root, "docker"), Disposition: policy.DispDenyExec}},
		Argv: []string{"/bin/sh", "-c", "true"},
	})
	if err != nil {
		t.Fatalf("Confine: %v", err)
	}
	if conf.Enforcement != model.EnforcementPartial {
		t.Fatalf("enforcement = %q, want partial", conf.Enforcement)
	}
	if len(conf.Gaps) == 0 || conf.Gaps[0] != "deny-exec" {
		t.Fatalf("gaps = %v, want deny-exec", conf.Gaps)
	}
	if len(conf.Degradations) == 0 {
		t.Fatal("the gap must be reported as a degradation")
	}
}

func TestConfineWrapsTheCommand(t *testing.T) {
	root := t.TempDir()
	ir := mustIR(t, policy.Input{Mode: model.ModeStandard, WorkspaceRoots: []string{root}})
	b := New("")

	conf, err := b.Confine(context.Background(), confine.Request{
		IR:   ir,
		Argv: []string{"/bin/sh", "-c", "echo hi"},
		Tag:  "tag-1",
	})
	if err != nil {
		t.Fatalf("Confine: %v", err)
	}

	if conf.Backend != "bwrap" || conf.Tag != "tag-1" {
		t.Fatalf("unexpected confined argv metadata: %+v", conf)
	}
	if conf.Argv[0] != b.path {
		t.Fatalf("argv must start with bwrap, got %q", conf.Argv[0])
	}
	sep := indexOf(conf.Argv, "--")
	if sep < 0 {
		t.Fatalf("argv must contain a -- separator: %v", conf.Argv)
	}
	tail := conf.Argv[sep+1:]
	if len(tail) != 3 || tail[0] != "/bin/sh" || tail[2] != "echo hi" {
		t.Fatalf("the command must follow -- unchanged, got %v", tail)
	}
	if !containsArg(conf.Argv, "--ro-bind") || !containsArg(conf.Argv, "--die-with-parent") {
		t.Fatalf("the default profile flags are missing: %v", conf.Argv)
	}
	if len(conf.DenialSignatures) == 0 || len(conf.RunnerFailureRules) == 0 {
		t.Fatal("the backend must publish denial and runner-failure dialects")
	}
}

func TestConfineRejectsNoneModeAndMissingPaths(t *testing.T) {
	root := t.TempDir()
	b := New("")

	noneIR := mustIR(t, policy.Input{Mode: model.ModeNone, WorkspaceRoots: []string{root}})
	if _, err := b.Confine(context.Background(), confine.Request{IR: noneIR, Argv: []string{"/bin/true"}}); err == nil {
		t.Fatal("the bwrap backend must refuse mode none")
	}

	ir := mustIR(t, policy.Input{
		Mode:           model.ModeStandard,
		WorkspaceRoots: []string{root},
		ExtraWritable:  []string{filepath.Join(root, "missing")},
	})
	if _, err := b.Confine(context.Background(), confine.Request{IR: ir, Argv: []string{"/bin/true"}}); err == nil {
		t.Fatal("a missing writable path must be reported")
	}
}

func TestConfineRefusesWritableFilesystemRoot(t *testing.T) {
	ir := &policy.IR{Mode: model.ModeStandard, WorkspaceRoots: []string{"/"}, TaskCwd: "/"}
	b := New("")
	if _, err := b.Confine(context.Background(), confine.Request{IR: ir, Argv: []string{"/bin/true"}}); err == nil {
		t.Fatal("making the filesystem root writable must be refused")
	}
}

func TestMissingBwrapIsReported(t *testing.T) {
	b := New(filepath.Join(t.TempDir(), "no-bwrap"))
	if err := b.Probe(context.Background()); err == nil {
		t.Fatal("a missing bwrap must fail the probe")
	}
	if _, err := b.Confine(context.Background(), confine.Request{Argv: []string{"/bin/true"}}); err == nil {
		t.Fatal("a missing bwrap must fail confinement")
	}
}

// TestIntegrationWriteScope exercises a real bubblewrap run.
func TestIntegrationWriteScope(t *testing.T) {
	b := New("")
	ctx := context.Background()
	if err := b.Probe(ctx); err != nil {
		t.Skipf("bwrap is unusable here: %v", err)
	}

	root := t.TempDir()
	scratch := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, ".git", "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".git", "config"), []byte("orig\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	ir := mustIR(t, policy.Input{
		Mode:           model.ModeStandard,
		WorkspaceRoots: []string{root},
		ScratchDir:     scratch,
	})
	deny, _ := policy.ForcedDeny(ir)

	run := func(command string) (string, string, int) {
		t.Helper()
		conf, err := b.Confine(ctx, confine.Request{
			IR:   ir,
			Deny: deny,
			Argv: []string{"/bin/sh", "-c", command},
			Tag:  "integration",
		})
		if err != nil {
			t.Fatalf("Confine: %v", err)
		}
		cmd := exec.Command(conf.Argv[0], conf.Argv[1:]...)
		var stdout, stderr strings.Builder
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err = cmd.Run()
		code := 0
		if exitErr, ok := err.(*exec.ExitError); ok {
			code = exitErr.ExitCode()
		} else if err != nil {
			t.Fatalf("run: %v", err)
		}
		return stdout.String(), stderr.String(), code
	}

	// Writing inside a writable root works.
	if _, stderr, code := run("echo hi > " + filepath.Join(root, "ok.txt")); code != 0 {
		t.Fatalf("writing inside the root failed: %s", stderr)
	}
	if _, err := os.Stat(filepath.Join(root, "ok.txt")); err != nil {
		t.Fatalf("the file was not created on the host: %v", err)
	}

	// Writing outside every writable path is denied, and the denial uses a
	// published dialect.
	_, stderr, code := run("echo hi > /etc/mothx-runner-probe")
	if code == 0 {
		t.Fatal("writing outside the writable set must fail")
	}
	if !matchesSignature(stderr, denialSignatures()) {
		t.Fatalf("denial output %q does not match a published signature", stderr)
	}

	// A governance file inside the writable root stays read-only.
	_, stderr, _ = run("echo hacked >> " + filepath.Join(root, ".git", "config"))
	if !strings.Contains(stderr, "Read-only file system") && !strings.Contains(stderr, "Permission denied") {
		t.Fatalf("governance file must not be writable, stderr = %q", stderr)
	}
	content, err := os.ReadFile(filepath.Join(root, ".git", "config"))
	if err != nil || string(content) != "orig\n" {
		t.Fatalf("governance file changed: %q (%v)", content, err)
	}

	// The task scratch is visible at /tmp and persists on the host.
	if _, stderr, code := run("echo scratch > /tmp/mothx-runner-probe"); code != 0 {
		t.Fatalf("writing to the scratch directory failed: %s", stderr)
	}
	if _, err := os.Stat(filepath.Join(scratch, "mothx-runner-probe")); err != nil {
		t.Fatalf("scratch write did not land on the host: %v", err)
	}

	// Reads stay unrestricted.
	if stdout, _, code := run("cat /etc/hostname"); code != 0 || strings.TrimSpace(stdout) == "" {
		t.Fatalf("reads must stay unrestricted (stdout=%q, code=%d)", stdout, code)
	}
}

func matchesSignature(output string, signatures []model.Signature) bool {
	for _, sig := range signatures {
		if sig.Regex {
			continue
		}
		if strings.Contains(output, sig.Match) {
			return true
		}
	}
	return false
}

func containsLine(plan []string, want string) bool {
	for _, entry := range plan {
		if entry == want {
			return true
		}
	}
	return false
}

func containsArg(argv []string, want string) bool { return indexOf(argv, want) >= 0 }

func indexOf(list []string, want string) int {
	for i, item := range list {
		if item == want {
			return i
		}
	}
	return -1
}

func TestStrictModeBindsRootsReadOnly(t *testing.T) {
	root := t.TempDir()
	ir := mustIR(t, policy.Input{Mode: model.ModeStrict, WorkspaceRoots: []string{root}})
	b := New("")

	plan, err := b.Mounts(ir, nil)
	if err != nil {
		t.Fatalf("Mounts: %v", err)
	}
	if !containsLine(plan, "ro-bind "+root+" -> "+root) {
		t.Fatalf("strict mode must mount the workspace root read-only (otherwise the /tmp scratch bind hides it): %v", plan)
	}
	if containsLine(plan, "bind "+root+" -> "+root) {
		t.Fatalf("strict mode must not bind the workspace root writable: %v", plan)
	}
}

func TestStandardModeDoesNotAddReadOnlyRoot(t *testing.T) {
	root := t.TempDir()
	ir := mustIR(t, policy.Input{Mode: model.ModeStandard, WorkspaceRoots: []string{root}})
	b := New("")

	plan, err := b.Mounts(ir, nil)
	if err != nil {
		t.Fatalf("Mounts: %v", err)
	}
	if containsLine(plan, "ro-bind "+root+" -> "+root) {
		t.Fatalf("standard mode must not downgrade the writable root: %v", plan)
	}
}
