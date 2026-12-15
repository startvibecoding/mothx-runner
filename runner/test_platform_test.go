package runner

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// outsideProbePath names a host path outside the workspace that the user can
// normally write. The sandbox must still refuse it.
func outsideProbePath(name string) string {
	if runtime.GOOS == "windows" {
		home := os.Getenv("USERPROFILE")
		if home == "" {
			home = os.TempDir()
		}
		return filepath.Join(home, name)
	}
	return "/etc/" + name
}

// workspaceRoot returns a workspace outside the per-user temporary directory.
// On macOS that directory is in the writable set for mktemp/xcrun/git, so
// t.TempDir() would make "strict mode" and "outside the root" tests meaningless.
func workspaceRoot(t *testing.T) string {
	t.Helper()
	if runtime.GOOS != "windows" {
		for _, base := range []string{"/var/tmp", "/tmp"} {
			info, err := os.Lstat(base)
			if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
				continue
			}
			if dir, err := os.MkdirTemp(base, "mothx-workspace-"); err == nil {
				t.Cleanup(func() { _ = os.RemoveAll(dir) })
				return dir
			}
		}
	}
	return t.TempDir()
}

func quoteProbePath(path string) string {
	if runtime.GOOS == "windows" {
		return `"` + path + `"`
	}
	return path
}

func readProbeCommand() string {
	if runtime.GOOS == "windows" {
		return `cat "C:\Windows\System32\drivers\etc\hosts"`
	}
	return "cat /etc/hosts"
}
