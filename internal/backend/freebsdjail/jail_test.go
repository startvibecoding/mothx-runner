package freebsdjail

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/startvibecoding/mothx-runner/internal/policy"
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
	mounts, links, err := buildMounts(root, jailRoot, writable, nil)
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
	mounts, _, err := buildMounts(root, jailRoot, []string{filepath.Join(root, "tmp", "w")}, nil)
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
	_, _, err := buildMounts(root, jailRoot, []string{filepath.Join(root, "work")}, nil)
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
	_, links, err := buildMounts(root, jailRoot, nil, nil)
	if err != nil {
		t.Fatalf("buildMounts: %v", err)
	}
	if len(links) != 1 || links[0].Target != "/usr/bin" {
		t.Fatalf("links = %+v", links)
	}
}

func TestBuildMountsAddsDenyOverlays(t *testing.T) {
	root := t.TempDir()
	jailRoot := t.TempDir()
	work := filepath.Join(root, "work")
	writeFile(t, filepath.Join(work, "config"))
	if err := os.MkdirAll(filepath.Join(work, "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(work, "tool"))
	writeFile(t, filepath.Join(root, "outside", "secret"))

	deny := []policy.DenyEntry{
		{Path: filepath.Join(work, "config"), Disposition: policy.DispReadOnly},
		{Path: filepath.Join(work, "hooks"), Disposition: policy.DispMask},
		{Path: filepath.Join(work, "tool"), Disposition: policy.DispDenyExec},
		{Path: filepath.Join(root, "outside", "secret"), Disposition: policy.DispReadOnly},
	}
	mounts, _, err := buildMounts(root, jailRoot, []string{work}, deny)
	if err != nil {
		t.Fatalf("buildMounts: %v", err)
	}
	targetFor := func(host string) string {
		return filepath.Join(jailRoot, strings.TrimPrefix(host, root))
	}
	found := map[string]plannedMount{}
	for _, mount := range mounts {
		found[mount.Target] = mount
	}
	if m := found[targetFor(filepath.Join(work, "config"))]; m.Kind != "null-ro" || m.Source != m.Target {
		t.Fatalf("read-only overlay = %+v", m)
	}
	if m := found[targetFor(filepath.Join(work, "hooks"))]; m.Kind != "tmpfs" {
		t.Fatalf("mask overlay = %+v", m)
	}
	if m := found[targetFor(filepath.Join(work, "tool"))]; m.Kind != "null-ro-noexec" || m.Source != m.Target {
		t.Fatalf("deny-exec overlay = %+v", m)
	}
	if m := found[targetFor(filepath.Join(root, "outside", "secret"))]; m.Kind != "null-ro" || m.Source == m.Target {
		t.Fatalf("outside read-only overlay = %+v", m)
	}
}

func TestBuildMountsRejectsMaskingAFile(t *testing.T) {
	root := t.TempDir()
	jailRoot := t.TempDir()
	work := filepath.Join(root, "work")
	writeFile(t, filepath.Join(work, "secret"))
	_, _, err := buildMounts(root, jailRoot, []string{work}, []policy.DenyEntry{
		{Path: filepath.Join(work, "secret"), Disposition: policy.DispMask},
	})
	if err == nil {
		t.Fatal("masking a file must fail closed")
	}
}
