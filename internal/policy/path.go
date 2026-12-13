package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Canonical resolves path to a canonical absolute form.
//
// Existing paths are fully resolved through symlinks. Paths that do not exist
// yet are resolved by canonicalising their longest existing ancestor and
// re-appending the missing suffix, so that callers can normalise scratch
// directories and deny targets before they are created.
func Canonical(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("absolute path for %q: %w", path, err)
	}
	abs = filepath.Clean(abs)

	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return canonicalOS(filepath.Clean(resolved)), nil
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("resolve %q: %w", abs, err)
	}

	var suffix []string
	parent := abs
	for {
		if _, err := os.Lstat(parent); err == nil {
			resolved, err := filepath.EvalSymlinks(parent)
			if err != nil {
				return "", fmt.Errorf("resolve %q: %w", parent, err)
			}
			for i := len(suffix) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, suffix[i])
			}
			return canonicalOS(filepath.Clean(resolved)), nil
		}
		next := filepath.Dir(parent)
		if next == parent {
			return "", fmt.Errorf("no existing parent for %q", abs)
		}
		suffix = append(suffix, filepath.Base(parent))
		parent = next
	}
}

// Logical returns the absolute, cleaned spelling of path without resolving
// symlinks. Deny entries keep both spellings so that a symlink swapped
// between two commands cannot move a path outside the policy.
func Logical(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("absolute path for %q: %w", path, err)
	}
	return filepath.Clean(abs), nil
}

// Key returns a comparison key for path. macOS (APFS by default) and Windows
// file systems are case-insensitive, so comparisons fold case there.
func Key(path string) string {
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return strings.ToLower(path)
	}
	return path
}

// Contains reports whether child is parent itself or lies beneath it.
func Contains(parent, child string) bool {
	p, c := Key(filepath.Clean(parent)), Key(filepath.Clean(child))
	if p == c {
		return true
	}
	sep := string(filepath.Separator)
	if !strings.HasSuffix(p, sep) {
		p += sep
	}
	return strings.HasPrefix(c, p)
}

// Overlaps reports whether either path contains the other.
func Overlaps(a, b string) bool {
	return Contains(a, b) || Contains(b, a)
}

// SymlinkComponent returns the first path component of the cleaned absolute
// path that is a symlink, if any. Components that do not exist yet are
// ignored: they cannot be symlinks.
func SymlinkComponent(path string) (string, bool) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", false
	}
	abs = filepath.Clean(abs)

	vol := filepath.VolumeName(abs)
	rest := strings.TrimPrefix(abs, vol)
	rest = strings.TrimPrefix(rest, string(filepath.Separator))

	prefix := vol + string(filepath.Separator)
	for _, part := range strings.Split(rest, string(filepath.Separator)) {
		if part == "" {
			continue
		}
		prefix = filepath.Join(prefix, part)
		info, err := os.Lstat(prefix)
		if err != nil {
			// Not existing yet: nothing to inspect further.
			return "", false
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return prefix, true
		}
	}
	return "", false
}
