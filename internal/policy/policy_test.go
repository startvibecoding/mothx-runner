package policy

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/startvibecoding/mothx-runner/internal/model"
)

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
	if ir.WorkspaceRoots[1] != filepath.Join(root, "sub") {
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
	if ir.TaskCwd != root {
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
	if len(standard) != 2 || standard[0] != root || standard[1] != extra {
		t.Fatalf("standard writable roots = %v, want [%s %s]", standard, root, extra)
	}

	strict := WritableRoots(build(model.ModeStrict))
	if len(strict) != 1 || strict[0] != extra {
		t.Fatalf("strict writable roots = %v, want [%s]", strict, extra)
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
