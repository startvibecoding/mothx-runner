//go:build linux

package runner

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/startvibecoding/mothx-runner/internal/backend/linuxlandlock"
	"github.com/startvibecoding/mothx-runner/internal/backend/none"
	"github.com/startvibecoding/mothx-runner/internal/confine"
	"github.com/startvibecoding/mothx-runner/internal/model"
	"github.com/startvibecoding/mothx-runner/internal/policy"
)

func landlockRunner(t *testing.T) (*Runner, *linuxlandlock.Backend) {
	t.Helper()
	helper := buildHelper(t)
	backend := linuxlandlock.New(helper)
	r, err := New(Options{StateDir: t.TempDir(), HelperPath: helper})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	r.setChain(backend, none.New())
	return r, backend
}

func TestLandlockFallbackEnforcesWriteScope(t *testing.T) {
	r, _ := landlockRunner(t)
	root := t.TempDir()
	gitDir := filepath.Join(root, ".git")
	if err := os.MkdirAll(filepath.Join(gitDir, "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte("orig\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Writing inside a writable root works.
	res, err := r.RunOnce(context.Background(), Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard}, Request{
		Command: "echo hi > " + filepath.Join(root, "ok.txt"),
	})
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if res.Backend != "landlock" {
		skipUnlessLandlock(t, res)
	}
	if res.ExitCode != 0 {
		t.Fatalf("writing inside the root failed: %s", res.Stderr)
	}
	if _, err := os.Stat(filepath.Join(root, "ok.txt")); err != nil {
		t.Fatalf("file not created: %v", err)
	}

	// Landlock enforces the write scope only: the governance carve-out is a
	// documented gap, reported instead of hidden.
	if res.Enforcement != EnforcementPartial {
		t.Fatalf("enforcement = %q, want partial (deny carve-outs are not expressible)", res.Enforcement)
	}
	if !hasGap(res.EnforcementGaps, "deny-entries") {
		t.Fatalf("gaps = %v, want deny-entries", res.EnforcementGaps)
	}

	// Writing outside every writable root is denied.
	outside := filepath.Join(t.TempDir(), "escape.txt")
	res, err = r.RunOnce(context.Background(), Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard}, Request{
		Command: "echo hi > " + outside,
	})
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if res.ExitCode == 0 {
		t.Fatal("writing outside the writable roots must fail under landlock")
	}
	if !res.Denied {
		t.Fatalf("the denial must be recognised: %q", res.Stderr)
	}
	if _, err := os.Stat(outside); err == nil {
		t.Fatal("the write escaped landlock")
	}

	// Reads stay unrestricted.
	res, err = r.RunOnce(context.Background(), Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard}, Request{
		Command: "cat /etc/hostname",
	})
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("reads must stay unrestricted: %s", res.Stderr)
	}

	// The gap is real: a governance file inside the writable root is writable
	// under landlock. The test documents it so that nobody assumes otherwise.
	res, err = r.RunOnce(context.Background(), Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard}, Request{
		Command: "echo hacked >> " + filepath.Join(gitDir, "config"),
	})
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("landlock is expected to allow this write (the gap must be reported, not enforced): %s", res.Stderr)
	}
	content, _ := os.ReadFile(filepath.Join(gitDir, "config"))
	if !strings.Contains(string(content), "hacked") {
		t.Fatalf("expected the carve-out gap to be observable, config = %q", content)
	}
}

func TestLandlockRequireModeRefusesTheGap(t *testing.T) {
	r, _ := landlockRunner(t)
	root := t.TempDir()

	_, err := r.RunOnce(context.Background(), Policy{
		WorkspaceRoots: []string{root},
		Mode:           ModeStrict,
		FailMode:       FailRequire,
	}, Request{Command: "echo hi"})
	if err == nil {
		t.Fatal("require mode must refuse a backend that cannot enforce the deny set")
	}
	if !strings.Contains(err.Error(), "deny") {
		t.Fatalf("error must name the missing dimension: %v", err)
	}
}

func TestLandlockNeedsTheHelper(t *testing.T) {
	backend := linuxlandlock.New(filepath.Join(t.TempDir(), "no-helper"))

	ir := policyOnlyIR(t)
	conf, err := backend.Confine(context.Background(), confine.Request{IR: ir, Argv: []string{"/bin/true"}})
	if err != nil {
		t.Fatalf("Confine must not need the helper: %v", err)
	}
	if conf.Shim == nil || conf.Shim.Landlock == nil {
		t.Fatalf("landlock must hand its restrictions to the shim: %+v", conf)
	}
	if len(conf.Shim.Landlock.WriteRoots) == 0 {
		t.Fatal("write roots missing from the shim spec")
	}

	// A multi-candidate chain probes landlock, finds the helper missing, and
	// degrades to none under the prefer fail mode. The degradation must be
	// reported; nothing may claim landlock was applied.
	r, err := New(Options{StateDir: t.TempDir(), HelperPath: filepath.Join(t.TempDir(), "no-helper")})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	r.setChain(backend, none.New())
	res, err := r.RunOnce(context.Background(), Policy{WorkspaceRoots: []string{t.TempDir()}, Mode: ModeStandard}, Request{Command: "echo hi"})
	if err != nil {
		t.Fatalf("prefer mode must degrade instead of failing: %v", err)
	}
	if res.Backend != "none" {
		t.Fatalf("backend = %q, want none (landlock was unusable)", res.Backend)
	}
	if res.Enforcement != EnforcementNone {
		t.Fatalf("enforcement = %q, want none", res.Enforcement)
	}

	// A single-candidate chain is not probed by design, so the missing helper
	// surfaces at execution time as a fail-closed error instead of a silent
	// unsandboxed run.
	single, err := New(Options{StateDir: t.TempDir(), HelperPath: filepath.Join(t.TempDir(), "no-helper")})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	single.setChain(backend)
	if _, err := single.RunOnce(context.Background(), Policy{WorkspaceRoots: []string{t.TempDir()}, Mode: ModeStandard}, Request{Command: "echo hi"}); err == nil {
		t.Fatal("a landlock selection without a helper must fail closed")
	}
}

func hasGap(gaps []string, want string) bool {
	for _, gap := range gaps {
		if gap == want {
			return true
		}
	}
	return false
}

func skipUnlessLandlock(t *testing.T, res *Result) {
	t.Helper()
	t.Skipf("landlock is unavailable on this host (backend=%s, enforcement=%s)", res.Backend, res.Enforcement)
}

func policyOnlyIR(t *testing.T) *policy.IR {
	t.Helper()
	ir, err := policy.Normalize(policy.Input{
		Mode:           model.ModeStandard,
		WorkspaceRoots: []string{t.TempDir()},
	})
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	return ir
}
