package freebsdjail

import (
	"os"
	"path/filepath"
	"testing"
)

func writeFile(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestBuildMountsCarvesAroundWritableRoots(t *testing.T) {
	root := t.TempDir()
	jailRoot := t.TempDir()
	writeFile(t, filepath.Join(root, "etc", "hosts"))
	writeFile(t, filepath.Join(root, "usr", "bin", "tool"))
	writeFile(t, filepath.Join(root, "usr", "home", "oe", "file"))
	writeFile(t, filepath.Join(root, "tmp", "w", "file"))
	writeFile(t, filepath.Join(root, "var", "log", "x"))
	writeFile(t, filepath.Join(root, "other", "file"))

	writable := []string{
		filepath.Join(root, "usr", "home", "oe"),
		filepath.Join(root, "tmp", "w"),
	}
	mounts, links, err := buildMounts(root, jailRoot, writable)
	if err != nil {
		t.Fatalf("buildMounts: %v", err)
	}
	if len(links) != 0 {
		t.Fatalf("links = %v", links)
	}

	found := map[string]plannedMount{}
	for _, mount := range mounts {
		found[filepath.ToSlash(mount.Source)] = mount
	}
	for _, path := range []string{
		filepath.Join(root, "usr", "home", "oe"),
		filepath.Join(root, "tmp", "w"),
	} {
		mount, ok := found[filepath.ToSlash(path)]
		if !ok || mount.Kind != "null-rw" {
			t.Fatalf("writable root %s was not mounted rw: %+v", path, mount)
		}
	}
	for _, path := range []string{
		filepath.Join(root, "usr"),
		filepath.Join(root, "usr", "home"),
		filepath.Join(root, "tmp"),
	} {
		if _, ok := found[filepath.ToSlash(path)]; ok {
			t.Fatalf("ancestor %s must be carved, not mounted as a unit", path)
		}
	}
	for _, path := range []string{
		filepath.Join(root, "etc"),
		filepath.Join(root, "usr", "bin"),
		filepath.Join(root, "var"),
		filepath.Join(root, "other"),
	} {
		mount, ok := found[filepath.ToSlash(path)]
		if !ok || mount.Kind != "null-ro" {
			t.Fatalf("%s should be mounted read-only: %+v", path, mount)
		}
	}
}

func TestBuildMountsSkipsTheStagingDirectory(t *testing.T) {
	root := t.TempDir()
	jailRoot := filepath.Join(root, "var", "tmp", "jail")
	writeFile(t, filepath.Join(root, "tmp", "w", "file"))
	if err := os.MkdirAll(jailRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	mounts, _, err := buildMounts(root, jailRoot, []string{filepath.Join(root, "tmp", "w")})
	if err != nil {
		t.Fatalf("buildMounts: %v", err)
	}
	for _, mount := range mounts {
		if mount.Source == jailRoot || filepath.HasPrefix(mount.Source, jailRoot+string(filepath.Separator)) {
			t.Fatalf("staging directory leaked into the mount table: %+v", mount)
		}
		if mount.Source == filepath.Join(root, "var") || mount.Source == filepath.Join(root, "var", "tmp") {
			t.Fatalf("staging ancestor %s must be carved", mount.Source)
		}
	}
}

func TestBuildMountsRejectsStagingInsideWritableRoot(t *testing.T) {
	root := t.TempDir()
	jailRoot := filepath.Join(root, "work", "jail")
	_, _, err := buildMounts(root, jailRoot, []string{filepath.Join(root, "work")})
	if err == nil {
		t.Fatal("a staging directory inside a writable root must be rejected")
	}
}

func TestBuildMountsKeepsFileSymlinks(t *testing.T) {
	root := t.TempDir()
	jailRoot := t.TempDir()
	writeFile(t, filepath.Join(root, "usr", "bin", "tool"))
	if err := os.Symlink("/usr/bin", filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	_, links, err := buildMounts(root, jailRoot, nil)
	if err != nil {
		t.Fatalf("buildMounts: %v", err)
	}
	if len(links) != 1 || links[0].Target != "/usr/bin" {
		t.Fatalf("links = %+v", links)
	}
}
