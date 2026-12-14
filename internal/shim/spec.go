// Package shim applies process limits in a short-lived helper process that
// then becomes the target command.
//
// Limits have to be in place before the command starts. Applying them from
// the runner would limit the runner itself, and prlimit(2) races with a child
// that has already forked. A helper that sets the limits and then execs the
// target is race-free and leaves no extra process behind.
package shim

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/startvibecoding/mothx-runner/internal/winsid"
)

// SpecEnv is the environment variable that carries the spec to the shim. The
// shim removes it before exec, so it never reaches the command.
const SpecEnv = "MOTHX_RUNNER_SHIM_SPEC"

// Spec is what the shim applies before exec.
type Spec struct {
	RLimits []RLimit `json:"rlimits,omitempty"`
	// NoNewPrivs makes setuid binaries ineffective for the command.
	NoNewPrivs bool `json:"noNewPrivs,omitempty"`
	// Landlock restricts writes to an explicit set of roots. It is
	// allow-list only: a path outside the roots is denied, and there is no
	// way to carve a read-only hole inside an allowed root.
	Landlock *LandlockSpec `json:"landlock,omitempty"`
	// Windows asks the shim to launch the target under a write-restricted
	// token, a low integrity level, DACL grants/denies and a Job Object.
	// Windows has no exec, so the shim becomes a launcher here rather than
	// merely applying limits and exec'ing.
	Windows *WindowsSpec `json:"windows,omitempty"`
	// Unveil applies OpenBSD unveil(2) rules. More specific paths may add
	// permissions or remove them; UnveilBlock locks the table before exec.
	Unveil []UnveilPath `json:"unveil,omitempty"`
	// Pledge applies OpenBSD pledge(2) promises after the unveil table is
	// locked.
	Pledge string `json:"pledge,omitempty"`
}

// UnveilPath is one unveil(2) rule.
type UnveilPath struct {
	Path        string `json:"path"`
	Permissions string `json:"permissions"`
}

// WindowsSpec is the data the Windows shim needs to build the token, the
// ACLs and the Job Object. It is policy data, never a command line.
type WindowsSpec struct {
	// WriteRoots are the only hierarchies the restricted token may write.
	WriteRoots []WindowsWriteRoot `json:"writeRoots,omitempty"`
	// ReadOnly paths get a deny-write ACE, including inherited descendants.
	ReadOnly []string `json:"readOnly,omitempty"`
	// Mask paths get a deny-all ACE (read and write).
	Mask []string `json:"mask,omitempty"`
	// DenyExec paths get a deny-execute ACE.
	DenyExec []string `json:"denyExec,omitempty"`
	// MaxProcs becomes the Job Object active-process limit.
	MaxProcs uint32 `json:"maxProcs,omitempty"`
	// MemoryBytes becomes the Job Object process-memory limit.
	MemoryBytes uint64 `json:"memoryBytes,omitempty"`
	// CPUSeconds becomes the Job Object per-process user-time limit.
	CPUSeconds uint64 `json:"cpuSeconds,omitempty"`
	// Integrity is "low" (default), "untrusted", or "medium" (no change).
	Integrity string `json:"integrity,omitempty"`
}

// WindowsWriteRoot pairs a writable path with the deterministic SID that the
// backend derived for it.
type WindowsWriteRoot struct {
	Path string `json:"path"`
	SID  string `json:"sid"`
}

// LandlockSpec is the write scope for a landlock layer.
type LandlockSpec struct {
	// WriteRoots are the only hierarchies that may be written. Reads are
	// not handled, so they stay unrestricted everywhere.
	WriteRoots []string `json:"writeRoots,omitempty"`
}

// RLimit is one resource limit.
type RLimit struct {
	// Resource is one of: nofile, fsize, cpu, as, nproc, core.
	Resource string `json:"resource"`
	Soft     uint64 `json:"soft"`
	Hard     uint64 `json:"hard"`
}

// Empty reports whether the spec would do nothing. A landlock layer with no
// write roots is deliberately not empty: it means "deny every write".
func (s Spec) Empty() bool {
	return len(s.RLimits) == 0 && !s.NoNewPrivs && s.Landlock == nil && s.Windows == nil &&
		len(s.Unveil) == 0 && s.Pledge == ""
}

// knownResources are the resource names the spec language accepts. Whether a
// platform can enforce them is a separate question, answered by Apply.
var knownResources = []string{"nofile", "fsize", "cpu", "as", "nproc", "core"}

// KnownResources lists the supported resource names.
func KnownResources() []string { return append([]string{}, knownResources...) }

func isKnownResource(name string) bool {
	for _, known := range knownResources {
		if known == name {
			return true
		}
	}
	return false
}

// Validate checks that every limit names a supported resource and is
// self-consistent.
func (s Spec) Validate() error {
	for _, limit := range s.RLimits {
		if !isKnownResource(limit.Resource) {
			return fmt.Errorf("unknown resource %q (known: %v)", limit.Resource, knownResources)
		}
		if limit.Soft > limit.Hard {
			return fmt.Errorf("resource %s: soft limit %d exceeds hard limit %d", limit.Resource, limit.Soft, limit.Hard)
		}
	}
	if s.Landlock != nil {
		for _, root := range s.Landlock.WriteRoots {
			if root == "" || root[0] != '/' {
				return fmt.Errorf("landlock write root %q must be an absolute path", root)
			}
		}
	}
	if s.Landlock != nil && s.Windows != nil {
		return errors.New("landlock and windows restrictions are mutually exclusive")
	}
	if len(s.Unveil) > 0 && s.Windows != nil {
		return errors.New("unveil and windows restrictions are mutually exclusive")
	}
	for _, rule := range s.Unveil {
		if rule.Path == "" || !filepath.IsAbs(rule.Path) {
			return fmt.Errorf("unveil path %q must be an absolute path", rule.Path)
		}
		for _, r := range rule.Permissions {
			if r != 'r' && r != 'w' && r != 'x' && r != 'c' {
				return fmt.Errorf("unveil path %q: permissions may only contain r, w, x or c", rule.Path)
			}
		}
	}
	if s.Windows != nil {
		if err := s.Windows.validate(); err != nil {
			return err
		}
	}
	return nil
}

func (w *WindowsSpec) validate() error {
	if w.Integrity != "" && w.Integrity != "low" && w.Integrity != "untrusted" && w.Integrity != "medium" {
		return fmt.Errorf("windows integrity %q must be low, untrusted or medium", w.Integrity)
	}
	for _, root := range w.WriteRoots {
		if root.Path == "" || !filepath.IsAbs(root.Path) {
			return fmt.Errorf("windows write root %q must be an absolute path", root.Path)
		}
		if err := winsid.Validate(root.SID); err != nil {
			return fmt.Errorf("windows write root %q: %w", root.Path, err)
		}
	}
	for _, group := range [][]string{w.ReadOnly, w.Mask, w.DenyExec} {
		for _, path := range group {
			if path == "" || !filepath.IsAbs(path) {
				return fmt.Errorf("windows deny path %q must be an absolute path", path)
			}
		}
	}
	return nil
}

// Encode renders the spec for the environment variable.
func (s Spec) Encode() (string, error) {
	if err := s.Validate(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return "", fmt.Errorf("encode shim spec: %w", err)
	}
	return string(raw), nil
}

// Decode parses a spec.
func Decode(raw string) (Spec, error) {
	var spec Spec
	if raw == "" {
		return spec, nil
	}
	if err := json.Unmarshal([]byte(raw), &spec); err != nil {
		return spec, fmt.Errorf("parse shim spec: %w", err)
	}
	if err := spec.Validate(); err != nil {
		return spec, err
	}
	return spec, nil
}

// SpecFromEnv reads the spec from the environment.
func SpecFromEnv() (Spec, error) { return Decode(os.Getenv(SpecEnv)) }

// Wrap returns the argv that runs the helper shim and then the target.
//
// The helper is addressed as "<helper> shim -- <target...>" so that a single
// binary can serve both the runner and the shim.
func Wrap(helper string, spec Spec, target []string) ([]string, error) {
	if helper == "" {
		return nil, errors.New("no shim helper path")
	}
	if len(target) == 0 {
		return nil, errors.New("no target argv")
	}
	if _, err := spec.Encode(); err != nil {
		return nil, err
	}
	argv := make([]string, 0, len(target)+3)
	argv = append(argv, helper, "shim", "--")
	return append(argv, target...), nil
}

// ResolveHelper locates the binary that implements the shim.
//
// Resource limits and landlock both need a helper process: the runner must
// not restrict itself, and the restrictions have to be in place before the
// command starts.
func ResolveHelper(path string) (string, error) {
	if path != "" {
		info, err := os.Stat(path)
		if err != nil {
			return "", fmt.Errorf("helper %s: %w", path, err)
		}
		if info.IsDir() {
			return "", fmt.Errorf("helper %s is a directory", path)
		}
		return path, nil
	}
	resolved, err := exec.LookPath("mothx-runner")
	if err != nil {
		return "", fmt.Errorf("mothx-runner helper not found in PATH: %w", err)
	}
	return resolved, nil
}

// CleanEnv returns the environment without the spec variable, for the exec.
func CleanEnv(env []string) []string {
	out := make([]string, 0, len(env))
	prefix := SpecEnv + "="
	for _, entry := range env {
		if len(entry) >= len(prefix) && entry[:len(prefix)] == prefix {
			continue
		}
		out = append(out, entry)
	}
	return out
}
