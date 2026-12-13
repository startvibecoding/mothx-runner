package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/startvibecoding/mothx-runner/internal/model"
)

// buildLargeTree creates a repository-shaped tree with the given number of
// directories and files, plus a few nested repositories.
func buildLargeTree(b *testing.B, dirs, filesPerDir int) string {
	b.Helper()
	root := b.TempDir()
	for d := 0; d < dirs; d++ {
		dir := filepath.Join(root, fmt.Sprintf("pkg%03d", d), "src")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			b.Fatal(err)
		}
		for f := 0; f < filesPerDir; f++ {
			path := filepath.Join(dir, fmt.Sprintf("file%02d.go", f))
			if err := os.WriteFile(path, []byte("package x\n"), 0o644); err != nil {
				b.Fatal(err)
			}
		}
	}
	for r := 0; r < 3; r++ {
		repo := filepath.Join(root, "nested", fmt.Sprintf("repo%d", r))
		if err := os.MkdirAll(filepath.Join(repo, ".git", "hooks"), 0o755); err != nil {
			b.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, ".git", "config"), []byte("[core]\n"), 0o644); err != nil {
			b.Fatal(err)
		}
	}
	return root
}

// BenchmarkForcedDenyLargeTree measures the per-command governance scan, which
// runs before every command a task executes.
func BenchmarkForcedDenyLargeTree(b *testing.B) {
	root := buildLargeTree(b, 100, 20) // 2000 files
	ir := mustNormalizeBench(b, root)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = ForcedDeny(ir)
	}
}

func mustNormalizeBench(b *testing.B, root string) *IR {
	b.Helper()
	ir, err := Normalize(Input{Mode: model.ModeStandard, WorkspaceRoots: []string{root}})
	if err != nil {
		b.Fatalf("Normalize: %v", err)
	}
	return ir
}

func BenchmarkForcedDenyFlatRoot(b *testing.B) {
	root := b.TempDir()
	if err := os.WriteFile(filepath.Join(root, ".mcp.json"), []byte("{}"), 0o644); err != nil {
		b.Fatal(err)
	}
	ir := mustNormalizeBench(b, root)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = ForcedDeny(ir)
	}
}

// BenchmarkForcedDenyWithNodeModules shows the effect of pruning dependency
// directories: the walk stops at the dependency boundary instead of burning
// the entry budget.
func BenchmarkForcedDenyWithNodeModules(b *testing.B) {
	root := b.TempDir()
	modules := filepath.Join(root, "node_modules")
	for pkg := 0; pkg < 100; pkg++ {
		dir := filepath.Join(modules, fmt.Sprintf("pkg%03d", pkg))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			b.Fatal(err)
		}
		for f := 0; f < 50; f++ {
			if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%02d.js", f)), []byte("x"), 0o644); err != nil {
				b.Fatal(err)
			}
		}
	}
	repo := filepath.Join(root, "src", "repo")
	if err := os.MkdirAll(filepath.Join(repo, ".git", "hooks"), 0o755); err != nil {
		b.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".git", "config"), []byte("x"), 0o644); err != nil {
		b.Fatal(err)
	}
	ir := mustNormalizeBench(b, root)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = ForcedDeny(ir)
	}
}
