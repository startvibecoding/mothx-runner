package windows_token

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/startvibecoding/mothx-runner/internal/confine"
	"github.com/startvibecoding/mothx-runner/internal/model"
	"github.com/startvibecoding/mothx-runner/internal/policy"
	"github.com/startvibecoding/mothx-runner/internal/winsid"
)

func TestCapsAndName(t *testing.T) {
	b := New("")
	if b.Name() != "windows-token" {
		t.Fatalf("Name = %q", b.Name())
	}
	caps := b.Caps()
	if !caps.WriteScope || !caps.DenyEntries || !caps.DenyExec || !caps.ProcTree {
		t.Fatalf("unexpected caps: %+v", caps)
	}
	if caps.ReadScope || caps.Network {
		t.Fatalf("read scope and network must stay false: %+v", caps)
	}
}

func TestConfineRefusesOffWindows(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Confine is supported on Windows")
	}
	b := New("")
	ir := &policy.IR{Mode: model.ModeStandard, WorkspaceRoots: []string{t.TempDir()}}
	_, err := b.Confine(context.Background(), confine.Request{IR: ir})
	if err == nil {
		t.Fatal("Confine must refuse off Windows")
	}
}

func TestWriteRootsDerivesStableSIDs(t *testing.T) {
	root := t.TempDir()
	scratch := t.TempDir()
	ir := &policy.IR{
		Mode:           model.ModeStandard,
		WorkspaceRoots: []string{root},
		ScratchDir:     scratch,
	}
	set, err := writeRoots(ir)
	if err != nil {
		t.Fatalf("writeRoots: %v", err)
	}
	if len(set.Write) != 2 {
		t.Fatalf("got %d write roots, want 2: %+v", len(set.Write), set.Write)
	}
	for _, entry := range set.Write {
		if err := winsid.Validate(entry.SID); err != nil {
			t.Fatalf("%s: %v", entry.Path, err)
		}
	}
	if set.Write[0].SID == set.Write[1].SID {
		t.Fatal("workspace and scratch SIDs must differ")
	}
}

func TestResolveDeniesPreMaterializesDirectories(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "protected.txt")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}
	entries := []policy.DenyEntry{
		{Path: file, Disposition: policy.DispReadOnly, Category: policy.CategoryPersistence},
		{Path: filepath.Join(dir, ".mcp.json"), Disposition: policy.DispReadOnly, Category: policy.CategoryPersistence},
		{Path: filepath.Join(dir, ".git", "hooks"), Disposition: policy.DispReadOnly, Category: policy.CategoryPersistence},
		{Path: filepath.Join(dir, ".mothx"), Disposition: policy.DispMask, Category: policy.CategoryPersistence},
	}
	set, gaps, degradations, err := resolveDenies(entries)
	if err != nil {
		t.Fatalf("resolveDenies: %v", err)
	}
	if len(set.ReadOnly) != 2 {
		t.Fatalf("read-only set = %v, want the file and .git/hooks", set.ReadOnly)
	}
	if len(set.Mask) != 1 {
		t.Fatalf("mask set = %v, want .mothx", set.Mask)
	}
	if _, err := os.Stat(filepath.Join(dir, ".git", "hooks")); err != nil {
		t.Fatalf(".git/hooks was not pre-materialized: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, ".mothx")); err != nil {
		t.Fatalf(".mothx was not pre-materialized: %v", err)
	}
	if len(gaps) != 1 || gaps[0] != "deny-carveout-absent" {
		t.Fatalf("gaps = %v, want one absent carve-out", gaps)
	}
	if len(degradations) != 1 {
		t.Fatalf("degradations = %+v, want one", degradations)
	}
}

func TestResolveDeniesDoesNotCreateFiles(t *testing.T) {
	dir := t.TempDir()
	absent := filepath.Join(dir, ".mcp.json")
	exists, err := ensureDenyPath(policy.DenyEntry{
		Path:        absent,
		Disposition: policy.DispReadOnly,
		Category:    policy.CategoryPersistence,
	})
	if err != nil {
		t.Fatalf("ensureDenyPath: %v", err)
	}
	if exists {
		t.Fatal("a missing file must not be invented")
	}
	if _, err := os.Stat(absent); !os.IsNotExist(err) {
		t.Fatalf(".mcp.json should not exist, stat err = %v", err)
	}
}

func TestDenialSignaturesAndDedupe(t *testing.T) {
	sigs := denialSignatures()
	found := false
	for _, sig := range sigs {
		if sig.Match == "Access is denied" {
			found = true
		}
	}
	if !found {
		t.Fatal("the English access-denied signature is missing")
	}
	list := []string{"a", "b", "a", ""}
	got := dedupe(list)
	if len(got) != 3 || got[0] != "a" || got[1] != "b" || got[2] != "" {
		t.Fatalf("dedupe = %v", got)
	}
}

func TestProbeRefusesOffWindows(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Probe is supported on Windows")
	}
	if err := New("").Probe(context.Background()); err == nil {
		t.Fatal("Probe must refuse off Windows")
	}
}
