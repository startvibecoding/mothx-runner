package policy

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/startvibecoding/mothx-runner/internal/model"
)

func mustCanonical(t *testing.T, path string) string {
	t.Helper()
	canonical, err := Canonical(path)
	if err != nil {
		t.Fatalf("Canonical(%q): %v", path, err)
	}
	return canonical
}

func TestNormalizeRequiresWorkspaceRoot(t *testing.T) {
	if _, err := Normalize(Input{Mode: model.ModeStandard}); err == nil {
		t.Fatal("expected an error when no workspace root is given")
	}
}

func TestNormalizeRejectsInvalidModes(t *testing.T) {
	root := t.TempDir()
	if _, err := Normalize(Input{Mode: model.Mode("bogus"), WorkspaceRoots: []string{root}}); err == nil {
		t.Fatal("expected an error for an invalid mode")
	}
	if _, err := Normalize(Input{Mode: model.ModeStandard, FailMode: model.FailMode("bogus"), WorkspaceRoots: []string{root}}); err == nil {
		t.Fatal("expected an error for an invalid fail mode")
	}
}

func TestNormalizeDerivesFailMode(t *testing.T) {
	root := t.TempDir()
	cases := map[model.Mode]model.FailMode{
		model.ModeStrict:   model.FailRequire,
		model.ModeStandard: model.FailPrefer,
		model.ModeNone:     model.FailNone,
	}
	for mode, want := range cases {
		ir, err := Normalize(Input{Mode: mode, WorkspaceRoots: []string{root}})
		if err != nil {
			t.Fatalf("Normalize(%s): %v", mode, err)
		}
		if ir.FailMode != want {
			t.Errorf("mode %s derived fail mode %q, want %q", mode, ir.FailMode, want)
		}
	}
}

func TestNormalizeExpandsRelativePathsAndDedupes(t *testing.T) {
	root := t.TempDir()
	ir, err := Normalize(Input{
		Mode:           model.ModeStandard,
		WorkspaceRoots: []string{root, root, "sub"},
		ExtraWritable:  []string{filepath.Join(root, "cache")},
	})
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	if len(ir.WorkspaceRoots) != 2 {
		t.Fatalf("workspace roots = %v, want two unique entries", ir.WorkspaceRoots)
	}
	if ir.WorkspaceRoots[1] != filepath.Join(mustCanonical(t, root), "sub") {
		t.Fatalf("relative root not expanded: %v", ir.WorkspaceRoots)
	}
	if len(ir.ExtraWritable) != 1 {
		t.Fatalf("extra writable = %v, want one entry", ir.ExtraWritable)
	}
}

func TestNormalizeRejectsDenyOverlappingWritable(t *testing.T) {
	root := t.TempDir()
	if _, err := Normalize(Input{
		Mode:           model.ModeStandard,
		WorkspaceRoots: []string{root},
		Deny:           []string{filepath.Join(root, "inner")},
	}); err == nil {
		t.Fatal("expected an error when a deny path overlaps a writable path")
	}
	if _, err := Normalize(Input{
		Mode:           model.ModeStandard,
		WorkspaceRoots: []string{root},
		Deny:           []string{filepath.Dir(root)},
	}); err == nil {
		t.Fatal("expected an error when a deny path contains a writable path")
	}
}

func TestNormalizeAcceptsDisjointDeny(t *testing.T) {
	root := t.TempDir()
	other := t.TempDir()
	ir, err := Normalize(Input{
		Mode:           model.ModeStandard,
		WorkspaceRoots: []string{root},
		Deny:           []string{other},
	})
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	if len(ir.Deny) != 1 || ir.Deny[0].Disposition != DispReadOnly || ir.Deny[0].Category != CategoryCaller {
		t.Fatalf("unexpected deny entry: %+v", ir.Deny)
	}
}

func TestNormalizeTaskCwd(t *testing.T) {
	root := t.TempDir()
	ir, err := Normalize(Input{Mode: model.ModeStandard, WorkspaceRoots: []string{root}})
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	if ir.TaskCwd != mustCanonical(t, root) {
		t.Fatalf("default task cwd = %q, want %q", ir.TaskCwd, root)
	}

	outside := t.TempDir()
	if _, err := Normalize(Input{
		Mode:           model.ModeStandard,
		WorkspaceRoots: []string{root},
		TaskCwd:        outside,
	}); err == nil {
		t.Fatal("expected an error for a task cwd outside every writable root")
	}

	// In none mode there is no boundary, so any cwd is accepted.
	if _, err := Normalize(Input{
		Mode:           model.ModeNone,
		WorkspaceRoots: []string{root},
		TaskCwd:        outside,
	}); err != nil {
		t.Fatalf("none mode must accept any cwd: %v", err)
	}
}

func TestNormalizeRejectsSymlinkedWritableRoot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the symlink check is deliberately skipped on Windows; junctions are common")
	}
	base := t.TempDir()
	real := filepath.Join(base, "real")
	if err := os.MkdirAll(real, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("symlinks unsupported: %v", err)
	}

	if _, err := Normalize(Input{Mode: model.ModeStandard, WorkspaceRoots: []string{link}}); err == nil {
		t.Fatal("expected an error for a symlinked writable root")
	}

	ir, err := Normalize(Input{
		Mode:              model.ModeStandard,
		WorkspaceRoots:    []string{link},
		AllowSymlinkRoots: []string{link},
	})
	if err != nil {
		t.Fatalf("opt-out must be accepted: %v", err)
	}
	if ir.WorkspaceRoots[0] != real {
		t.Fatalf("workspace root = %q, want the resolved path %q", ir.WorkspaceRoots[0], real)
	}
}

func TestNormalizeCopiesEnv(t *testing.T) {
	root := t.TempDir()
	env := map[string]string{"A": "1"}
	ir, err := Normalize(Input{Mode: model.ModeStandard, WorkspaceRoots: []string{root}, Env: env})
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	env["A"] = "changed"
	if ir.Env["A"] != "1" {
		t.Fatal("policy must copy the environment overlay")
	}
}

func TestWritableRootsPerMode(t *testing.T) {
	root := t.TempDir()
	extra := t.TempDir()
	scratch := t.TempDir()

	build := func(mode model.Mode) *IR {
		ir, err := Normalize(Input{
			Mode:           mode,
			WorkspaceRoots: []string{root},
			ExtraWritable:  []string{extra},
			ScratchDir:     scratch,
		})
		if err != nil {
			t.Fatalf("Normalize(%s): %v", mode, err)
		}
		return ir
	}

	standard := WritableRoots(build(model.ModeStandard))
	longRoot, longExtra := mustCanonical(t, root), mustCanonical(t, extra)
	if len(standard) != 2 || standard[0] != longRoot || standard[1] != longExtra {
		t.Fatalf("standard writable roots = %v, want [%s %s]", standard, longRoot, longExtra)
	}

	strict := WritableRoots(build(model.ModeStrict))
	if len(strict) != 1 || strict[0] != longExtra {
		t.Fatalf("strict writable roots = %v, want [%s]", strict, longExtra)
	}

	if none := WritableRoots(build(model.ModeNone)); none != nil {
		t.Fatalf("none mode writable roots = %v, want nil", none)
	}

	all := AllWritable(build(model.ModeStrict))
	if len(all) != 2 {
		t.Fatalf("strict all-writable = %v, want extra + scratch", all)
	}
}

func TestSortMountsIsStableForEqualLength(t *testing.T) {
	got := SortMounts([]string{"/bb", "/aa"})
	if got[0] != "/aa" || got[1] != "/bb" {
		t.Fatalf("SortMounts = %v, want deterministic order", got)
	}
}

func TestScopeDefaultsAndValidation(t *testing.T) {
	root := t.TempDir()
	ir, err := Normalize(Input{Mode: model.ModeStandard, WorkspaceRoots: []string{root}})
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	if ir.Scope != model.ScopeCommand {
		t.Fatalf("scope = %q, want command by default", ir.Scope)
	}
	for _, scope := range []model.Scope{model.ScopeSession, model.ScopeProcess} {
		ir, err := Normalize(Input{Mode: model.ModeStandard, Scope: scope, WorkspaceRoots: []string{root}})
		if err != nil {
			t.Fatalf("Normalize %s: %v", scope, err)
		}
		if ir.Scope != scope {
			t.Fatalf("scope = %q, want %q", ir.Scope, scope)
		}
	}
	if _, err := Normalize(Input{Mode: model.ModeStandard, Scope: model.Scope("bogus"), WorkspaceRoots: []string{root}}); err == nil {
		t.Fatal("an invalid scope must be rejected")
	}
}

func TestProfileDefaultsAndValidation(t *testing.T) {
	root := t.TempDir()

	ir, err := Normalize(Input{Mode: model.ModeStandard, WorkspaceRoots: []string{root}})
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	if ir.Profile != model.ProfileWriteScope {
		t.Fatalf("profile = %q, want write-scope by default", ir.Profile)
	}

	ir, err = Normalize(Input{
		Mode:           model.ModeStandard,
		Profile:        model.ProfileDenyDefault,
		WorkspaceRoots: []string{root},
	})
	if err != nil {
		t.Fatalf("Normalize deny-default: %v", err)
	}
	if ir.Profile != model.ProfileDenyDefault {
		t.Fatalf("profile = %q, want deny-default", ir.Profile)
	}

	if _, err := Normalize(Input{
		Mode:           model.ModeStandard,
		Profile:        model.Profile("bogus"),
		WorkspaceRoots: []string{root},
	}); err == nil {
		t.Fatal("an invalid profile must be rejected")
	}
	if _, err := Normalize(Input{
		Mode:           model.ModeNone,
		Profile:        model.ProfileDenyDefault,
		WorkspaceRoots: []string{root},
	}); err == nil {
		t.Fatal("deny-default with mode none must be rejected")
	}
}

func TestCredentialMaskNormalization(t *testing.T) {
	root := t.TempDir()
	secret := filepath.Join(root, "secret.txt")
	if err := os.WriteFile(secret, []byte("s"), 0o600); err != nil {
		t.Fatal(err)
	}

	ir, err := Normalize(Input{
		Mode:              model.ModeStandard,
		WorkspaceRoots:    []string{root},
		CredentialMask:    []string{secret},
		CredentialMaskEnv: []string{"AWS_SECRET_ACCESS_KEY"},
	})
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	if len(ir.CredentialMask) != 1 || ir.CredentialMask[0] != mustCanonical(t, secret) {
		t.Fatalf("credential mask = %v", ir.CredentialMask)
	}
	if len(ir.CredentialMaskEnv) != 1 || ir.CredentialMaskEnv[0] != "AWS_SECRET_ACCESS_KEY" {
		t.Fatalf("credential env mask = %v", ir.CredentialMaskEnv)
	}

	if _, err := Normalize(Input{
		Mode:           model.ModeStandard,
		WorkspaceRoots: []string{root},
		CredentialMask: []string{""},
	}); err == nil {
		t.Fatal("an empty credential path must be rejected")
	}
	if _, err := Normalize(Input{
		Mode:              model.ModeStandard,
		WorkspaceRoots:    []string{root},
		CredentialMaskEnv: []string{"NOT-VALID"},
	}); err == nil {
		t.Fatal("an invalid environment variable name must be rejected")
	}
}

func TestVirtualCommandsAreOptIn(t *testing.T) {
	root := t.TempDir()
	ir, err := Normalize(Input{Mode: model.ModeStandard, WorkspaceRoots: []string{root}})
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	if ir.VirtualCommands {
		t.Fatal("virtual commands must be off by default")
	}
	ir, err = Normalize(Input{Mode: model.ModeStandard, WorkspaceRoots: []string{root}, VirtualCommands: true})
	if err != nil {
		t.Fatalf("Normalize opt-in: %v", err)
	}
	if !ir.VirtualCommands {
		t.Fatal("virtual commands opt-in was lost")
	}
}
