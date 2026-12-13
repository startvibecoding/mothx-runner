package runner

import (
	"os"
	"path/filepath"
	"runtime"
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
	return "cat /etc/hostname"
}
