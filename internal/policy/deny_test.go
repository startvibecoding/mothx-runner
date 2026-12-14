package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/startvibecoding/mothx-runner/internal/model"
)

func mustNormalize(t *testing.T, in Input) *IR {
	t.Helper()
	ir, err := Normalize(in)
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	return ir
}

func writeFile(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func findEntry(entries []DenyEntry, path string) (DenyEntry, bool) {
	canonical := path
	if c, err := Canonical(path); err == nil {
		canonical = c
	}
	for _, entry := range entries {
		if strings.EqualFold(entry.Path, canonical) {
			return entry, true
		}
	}
	return DenyEntry{}, false
}

func TestForcedDenyCoversGovernanceFiles(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, ".git", "config"))
	writeFile(t, filepath.Join(root, ".git", "hooks", "pre-commit"))
	writeFile(t, filepath.Join(root, ".mcp.json"))
	writeFile(t, filepath.Join(root, ".bashrc"))

	ir := mustNormalize(t, Input{Mode: model.ModeStandard, WorkspaceRoots: []string{root}})
	entries, degradations := ForcedDeny(ir)
	if len(degradations) != 0 {
		t.Fatalf("unexpected degradations: %+v", degradations)
	}

	for _, want := range []string{
		filepath.Join(root, ".git", "config"),
		filepath.Join(root, ".git", "hooks"),
		filepath.Join(root, ".mcp.json"),
		filepath.Join(root, ".bashrc"),
	} {
		entry, ok := findEntry(entries, want)
		if !ok {
			t.Fatalf("missing forced deny entry for %s (got %+v)", want, entries)
		}
		if entry.Disposition != DispReadOnly || entry.Category != CategoryPersistence {
			t.Fatalf("entry %s = %+v, want read-only persistence", want, entry)
		}
	}
}

func TestForcedDenyProtectGitCoversWholeGitDir(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, ".git", "config"))

	ir := mustNormalize(t, Input{Mode: model.ModeStandard, WorkspaceRoots: []string{root}, ProtectGit: true})
	entries, _ := ForcedDeny(ir)

	entry, ok := findEntry(entries, filepath.Join(root, ".git"))
	if !ok {
		t.Fatalf("expected the whole .git directory to be protected, got %+v", entries)
	}
	if entry.Disposition != DispReadOnly {
		t.Fatalf("git entry disposition = %q, want read-only", entry.Disposition)
	}
}

func TestForcedDenyFindsNestedRepositories(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "sub", "repo", ".git", "config"))

	ir := mustNormalize(t, Input{Mode: model.ModeStandard, WorkspaceRoots: []string{root}})
	entries, _ := ForcedDeny(ir)

	if _, ok := findEntry(entries, filepath.Join(root, "sub", "repo", ".git", "config")); !ok {
		t.Fatalf("nested repository not covered: %+v", entries)
	}
}

func TestForcedDenyNoneModeReturnsCallerEntriesOnly(t *testing.T) {
	root := t.TempDir()
	other := t.TempDir()
	writeFile(t, filepath.Join(root, ".git", "config"))

	ir := mustNormalize(t, Input{
		Mode:           model.ModeNone,
		WorkspaceRoots: []string{root},
		Deny:           []string{other},
	})
	entries, _ := ForcedDeny(ir)
	if len(entries) != 1 || !strings.EqualFold(entries[0].Path, mustCanonical(t, other)) {
		t.Fatalf("none mode must only carry caller entries, got %+v", entries)
	}
}

func TestForcedDenyReportsTruncatedScan(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 20; i++ {
		writeFile(t, filepath.Join(root, "dir", string(rune('a'+i)), "file"))
	}

	ir := mustNormalize(t, Input{
		Mode:           model.ModeStandard,
		WorkspaceRoots: []string{root},
		ScanLimits:     ScanLimits{MaxDepth: 8, MaxEntries: 3},
	})
	_, degradations := ForcedDeny(ir)
	if len(degradations) != 1 || degradations[0].Code != "deny-scan-truncated" {
		t.Fatalf("expected a truncation degradation, got %+v", degradations)
	}
}

func TestForcedDenyMasksChannelInsideWritableSet(t *testing.T) {
	home := t.TempDir()
	colima := filepath.Join(home, ".colima")
	if err := os.MkdirAll(colima, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	root := t.TempDir()
	ir := mustNormalize(t, Input{
		Mode:           model.ModeStandard,
		WorkspaceRoots: []string{root},
		ExtraWritable:  []string{home},
	})
	entries, _ := ForcedDeny(ir)

	entry, ok := findEntry(entries, colima)
	if !ok {
		t.Fatalf("channel inside a writable path must be masked, got %+v", entries)
	}
	if entry.Disposition != DispMask || entry.Category != CategoryChannel {
		t.Fatalf("channel entry = %+v, want mask/channel", entry)
	}
}

func TestForcedDenySkipsChannelOutsideWritableSet(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".colima"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	root := t.TempDir()
	ir := mustNormalize(t, Input{Mode: model.ModeStandard, WorkspaceRoots: []string{root}})
	entries, _ := ForcedDeny(ir)

	for _, entry := range entries {
		if entry.Category == CategoryChannel {
			t.Fatalf("channels outside the writable set must not be materialised, got %+v", entry)
		}
	}
}

func TestForcedDenyBlocksContainerBinaryInsideWritableSet(t *testing.T) {
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	binaryName := "docker"
	if runtime.GOOS == "windows" {
		binaryName = "docker.exe"
	}
	binary := filepath.Join(binDir, binaryName)
	if err := os.WriteFile(binary, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir)

	ir := mustNormalize(t, Input{Mode: model.ModeStandard, WorkspaceRoots: []string{root}})
	entries, _ := ForcedDeny(ir)

	entry, ok := findEntry(entries, binary)
	if !ok {
		t.Fatalf("container binary inside a writable root must be denied, got %+v", entries)
	}
	if entry.Disposition != DispDenyExec {
		t.Fatalf("binary entry disposition = %q, want deny-exec", entry.Disposition)
	}
}

func TestForcedDenyIsDeterministic(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, ".git", "config"))
	writeFile(t, filepath.Join(root, ".mcp.json"))

	ir := mustNormalize(t, Input{Mode: model.ModeStandard, WorkspaceRoots: []string{root}})
	first, _ := ForcedDeny(ir)
	second, _ := ForcedDeny(ir)

	if len(first) != len(second) {
		t.Fatalf("entry count changed between runs: %d vs %d", len(first), len(second))
	}
	for i := range first {
		if first[i] != second[i] {
			t.Fatalf("entry %d differs between runs: %+v vs %+v", i, first[i], second[i])
		}
	}
}

func TestForcedDenyPrunesDependencyDirectories(t *testing.T) {
	root := t.TempDir()

	// A large dependency tree: walking it would burn the scan budget.
	for i := 0; i < 100; i++ {
		writeFile(t, filepath.Join(root, "node_modules", fmt.Sprintf("pkg%03d", i), "index.js"))
	}
	// A repository nested inside the dependency tree is not covered.
	writeFile(t, filepath.Join(root, "node_modules", "evil", ".git", "config"))
	// A repository outside it is covered.
	writeFile(t, filepath.Join(root, "sub", ".git", "config"))

	ir := mustNormalize(t, Input{Mode: model.ModeStandard, WorkspaceRoots: []string{root}})
	entries, degradations := ForcedDeny(ir)

	if _, ok := findEntry(entries, filepath.Join(root, "sub", ".git", "config")); !ok {
		t.Fatalf("repository outside the pruned tree is not covered: %+v", entries)
	}
	if _, ok := findEntry(entries, filepath.Join(root, "node_modules", "evil", ".git", "config")); ok {
		t.Fatal("the pruned dependency tree must not be descended into")
	}
	for _, d := range degradations {
		if d.Code == "deny-scan-truncated" {
			t.Fatalf("pruning must keep the scan within budget, got %+v", d)
		}
	}
}

func TestForcedDenyStillCoversGovernanceDirectlyInRoot(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, ".mcp.json"))
	writeFile(t, filepath.Join(root, ".mothx", "config"))

	ir := mustNormalize(t, Input{Mode: model.ModeStandard, WorkspaceRoots: []string{root}})
	entries, _ := ForcedDeny(ir)
	for _, want := range []string{filepath.Join(root, ".mcp.json"), filepath.Join(root, ".mothx")} {
		if _, ok := findEntry(entries, want); !ok {
			t.Fatalf("governance path %s missing: %+v", want, entries)
		}
	}
}

func TestForcedDenyMasksExistingCredentialsOnly(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	secret := filepath.Join(outside, "credentials")
	writeFile(t, secret)
	missing := filepath.Join(outside, "not-there")

	ir := mustNormalize(t, Input{
		Mode:           model.ModeStandard,
		WorkspaceRoots: []string{root},
		CredentialMask: []string{secret, missing},
	})
	entries, _ := ForcedDeny(ir)

	entry, ok := findEntry(entries, mustCanonical(t, secret))
	if !ok {
		t.Fatalf("credential mask missing: %+v", entries)
	}
	if entry.Disposition != DispMask || entry.Category != CategoryCredential {
		t.Fatalf("credential entry = %+v, want mask/credential", entry)
	}
	if _, ok := findEntry(entries, mustCanonical(t, missing)); ok {
		t.Fatal("a missing credential path must not produce a mask entry")
	}
}
