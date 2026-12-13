package policy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCanonicalResolvesSymlinks(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	if err := os.MkdirAll(real, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("symlinks unsupported: %v", err)
	}

	got, err := Canonical(filepath.Join(link, "file.txt"))
	if err != nil {
		t.Fatalf("Canonical: %v", err)
	}
	want := filepath.Join(mustCanonical(t, real), "file.txt")
	if got != want {
		t.Fatalf("Canonical(%q) = %q, want %q", link, got, want)
	}
}

func TestCanonicalMissingPathUsesExistingAncestor(t *testing.T) {
	base := t.TempDir()
	missing := filepath.Join(base, "a", "b", "c")

	got, err := Canonical(missing)
	if err != nil {
		t.Fatalf("Canonical: %v", err)
	}
	want := filepath.Join(mustCanonical(t, base), "a", "b", "c")
	if got != want {
		t.Fatalf("Canonical(%q) = %q, want %q", missing, got, want)
	}
}

func TestCanonicalEmpty(t *testing.T) {
	got, err := Canonical("")
	if err != nil || got != "" {
		t.Fatalf("Canonical(\"\") = %q, %v; want \"\", nil", got, err)
	}
}

func TestContainsAndOverlaps(t *testing.T) {
	cases := []struct {
		parent, child string
		contains      bool
	}{
		{"/a", "/a", true},
		{"/a", "/a/b", true},
		{"/a", "/ab", false},
		{"/a/b", "/a", false},
		{"/a", "/a/b/c", true},
	}
	for _, tc := range cases {
		if got := Contains(tc.parent, tc.child); got != tc.contains {
			t.Errorf("Contains(%q, %q) = %v, want %v", tc.parent, tc.child, got, tc.contains)
		}
	}
	if !Overlaps("/a", "/a/b") || !Overlaps("/a/b", "/a") {
		t.Error("Overlaps must be symmetric for nested paths")
	}
	if Overlaps("/a", "/b") {
		t.Error("disjoint paths must not overlap")
	}
}

func TestSymlinkComponent(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	if err := os.MkdirAll(real, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("symlinks unsupported: %v", err)
	}

	if got, ok := SymlinkComponent(filepath.Join(link, "child")); !ok || got != link {
		t.Fatalf("SymlinkComponent = (%q, %v), want (%q, true)", got, ok, link)
	}
	if _, ok := SymlinkComponent(real); ok {
		t.Fatal("plain directory must not report a symlink component")
	}
}

func TestSortMountsParentsFirst(t *testing.T) {
	got := SortMounts([]string{"/a/b/c", "/a", "/a/b"})
	want := []string{"/a", "/a/b", "/a/b/c"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("SortMounts = %v, want %v", got, want)
		}
	}
}
