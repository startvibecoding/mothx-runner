//go:build linux

// Package linuxbwrap confines commands with bubblewrap.
//
// The default profile is deliberately small: a read-only root, an explicit set
// of writable binds, a pid namespace and die-with-parent. That is what
// "control the blast radius" needs; syscall-level hardening (seccomp, a
// two-stage bootstrap) is an optional later stage and is not part of this
// backend.
package linuxbwrap

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/startvibecoding/mothx-runner/internal/confine"
	"github.com/startvibecoding/mothx-runner/internal/model"
	"github.com/startvibecoding/mothx-runner/internal/policy"
)

// Backend confines commands with bubblewrap.
type Backend struct {
	path string
	// lookupErr records why bwrap could not be located, so that Probe can
	// report a usable reason.
	lookupErr error
}

// New returns a backend. An empty path makes it look bwrap up in PATH.
func New(path string) *Backend {
	b := &Backend{path: path}
	if b.path == "" {
		resolved, err := exec.LookPath("bwrap")
		if err != nil {
			b.lookupErr = fmt.Errorf("bwrap not found in PATH: %w", err)
			return b
		}
		b.path = resolved
	}
	if _, err := os.Stat(b.path); err != nil {
		b.lookupErr = fmt.Errorf("bwrap at %s is unusable: %w", b.path, err)
	}
	return b
}

// Name implements confine.Backend.
func (b *Backend) Name() string { return "bwrap" }

// Caps implements confine.Backend.
//
// DenyExec is false: blocking a specific binary needs seccomp, which this
// backend does not install. The gap is reported instead of being hidden.
func (b *Backend) Caps() model.Caps {
	return model.Caps{WriteScope: true, DenyEntries: true, ProcTree: true}
}

// Probe runs a real profile, not a version check: bubblewrap accepts
// --help on hosts that still refuse the namespace setup we need.
func (b *Backend) Probe(ctx context.Context) error {
	if b.lookupErr != nil {
		return b.lookupErr
	}
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	args := append(b.baseArgs("/"), "--", "/bin/sh", "-c",
		"test -r /proc/self/status && test -d /dev && test -w /dev/null")
	cmd := exec.CommandContext(probeCtx, b.path, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		reason := strings.TrimSpace(string(out))
		if reason == "" {
			return fmt.Errorf("bwrap probe failed: %w", err)
		}
		return fmt.Errorf("bwrap probe failed: %w: %s", err, reason)
	}
	return nil
}

func (b *Backend) baseArgs(chdir string) []string {
	return []string{
		"--ro-bind", "/", "/",
		"--dev", "/dev",
		"--unshare-pid", "--proc", "/proc",
		"--die-with-parent",
		"--new-session",
		// Explicit user namespace: do not rely on bwrap's implicit behaviour,
		// which is skipped when running as uid 0.
		"--unshare-user",
		"--unshare-ipc", "--unshare-uts",
		"--cap-drop", "ALL",
		"--chdir", chdir,
	}
}

// Confine builds the bubblewrap argv for one command.
func (b *Backend) Confine(_ context.Context, req confine.Request) (*confine.ConfinedArgv, error) {
	if b.lookupErr != nil {
		return nil, b.lookupErr
	}
	ir := req.IR
	if ir.Mode == model.ModeNone {
		return nil, errors.New("bwrap backend cannot serve mode none")
	}

	mounts, gaps, degradations, err := b.mounts(ir, req.Deny)
	if err != nil {
		return nil, err
	}

	args := b.baseArgs(ir.TaskCwd)
	for _, m := range mounts {
		args = append(args, m.args()...)
	}
	args = append(args, "--")
	args = append(args, req.Argv...)

	enforcement := model.EnforcementFull
	if len(gaps) > 0 {
		enforcement = model.EnforcementPartial
	}

	return &confine.ConfinedArgv{
		Argv:               append([]string{b.path}, args...),
		Backend:            b.Name(),
		Enforcement:        enforcement,
		Gaps:               gaps,
		DenialSignatures:   denialSignatures(),
		RunnerFailureRules: runnerFailureRules(),
		Degradations:       degradations,
		Tag:                req.Tag,
	}, nil
}

type mount struct {
	kind string // bind | ro-bind | mask-file | mask-dir
	src  string
	dest string
}

func (m mount) args() []string {
	switch m.kind {
	case "bind":
		return []string{"--bind", m.src, m.dest}
	case "ro-bind":
		return []string{"--ro-bind", m.src, m.dest}
	case "mask-file":
		return []string{"--bind", m.src, m.dest}
	case "mask-dir":
		return []string{"--tmpfs", m.dest}
	default:
		return nil
	}
}

func (b *Backend) mounts(ir *policy.IR, deny []policy.DenyEntry) ([]mount, []string, []model.Degradation, error) {
	var mounts []mount
	var gaps []string
	var degradations []model.Degradation

	for _, path := range policy.AllWritable(ir) {
		if path == "/" {
			return nil, nil, nil, errors.New("refusing to make the filesystem root writable")
		}
		if err := mustExist(path); err != nil {
			return nil, nil, nil, err
		}
		mounts = append(mounts, mount{kind: "bind", src: path, dest: path})
	}

	// In strict mode the workspace roots are not writable, so they are not
	// bound above. They still need an explicit mount: the scratch directory is
	// bound over /tmp, which would otherwise hide any root that happens to live
	// under /tmp.
	if ir.Mode == model.ModeStrict {
		writable := policy.AllWritable(ir)
		for _, root := range ir.WorkspaceRoots {
			if containsPath(writable, root) {
				continue
			}
			if err := mustExist(root); err != nil {
				return nil, nil, nil, err
			}
			mounts = append(mounts, mount{kind: "ro-bind", src: root, dest: root})
		}
	}

	// The task scratch directory is bound at /tmp so that temporary files
	// survive across commands in the same task.
	if ir.ScratchDir != "" {
		if err := mustExist(ir.ScratchDir); err != nil {
			return nil, nil, nil, err
		}
		mounts = append(mounts, mount{kind: "bind", src: ir.ScratchDir, dest: "/tmp"})
	}

	for _, entry := range deny {
		switch entry.Disposition {
		case policy.DispReadOnly:
			if err := mustExist(entry.Path); err != nil {
				return nil, nil, nil, err
			}
			mounts = append(mounts, mount{kind: "ro-bind", src: entry.Path, dest: entry.Path})
		case policy.DispMask:
			info, err := os.Lstat(entry.Path)
			if err != nil {
				return nil, nil, nil, fmt.Errorf("masked path %s: %w", entry.Path, err)
			}
			if info.IsDir() {
				mounts = append(mounts, mount{kind: "mask-dir", dest: entry.Path})
			} else {
				mounts = append(mounts, mount{kind: "mask-file", src: "/dev/null", dest: entry.Path})
			}
		case policy.DispDenyExec:
			gaps = appendUnique(gaps, "deny-exec")
			degradations = append(degradations, model.Degradation{
				Code:      "deny-exec-unsupported",
				Dimension: "deny-exec",
				Reason:    "bubblewrap cannot block a specific binary; it needs seccomp, which is an optional hardening stage",
				Severity:  model.SeverityWarn,
			})
		}
	}

	// Parents must be mounted before children, and a deny override must come
	// after the writable root that contains it. Sorting by destination length
	// achieves both.
	sortMounts(mounts)
	return mounts, gaps, degradations, nil
}

func sortMounts(mounts []mount) {
	for i := 1; i < len(mounts); i++ {
		for j := i; j > 0; j-- {
			if len(mounts[j].dest) >= len(mounts[j-1].dest) {
				break
			}
			mounts[j], mounts[j-1] = mounts[j-1], mounts[j]
		}
	}
}

func mustExist(path string) error {
	if _, err := os.Lstat(path); err != nil {
		return fmt.Errorf("path %s: %w", path, err)
	}
	return nil
}

func containsPath(list []string, want string) bool {
	for _, item := range list {
		if policy.Key(item) == policy.Key(want) {
			return true
		}
	}
	return false
}

func appendUnique(list []string, value string) []string {
	for _, item := range list {
		if item == value {
			return list
		}
	}
	return append(list, value)
}

// denialSignatures describe what a denied operation looks like.
//
// The denial is reported by the program running inside the sandbox (the
// shell, libc), not by bubblewrap, so the dialect is the errno text.
func denialSignatures() []model.Signature {
	return []model.Signature{
		{Match: "Read-only file system", Stream: "stderr"},
		{Match: "Permission denied", Stream: "stderr"},
		{Match: "Operation not permitted", Stream: "stderr"},
	}
}

// runnerFailureRules describe what a bubblewrap failure looks like: bwrap
// prints its own diagnostics with a "bwrap: " prefix and exits with 1.
func runnerFailureRules() []model.FailureRule {
	exitOne := 1
	return []model.FailureRule{
		{Match: "bwrap: ", ExitCode: &exitOne},
	}
}

// DescribeMounts renders the mount plan for diagnostics and tests.
func DescribeMounts(mounts []mount) []string {
	out := make([]string, 0, len(mounts))
	for _, m := range mounts {
		out = append(out, fmt.Sprintf("%s %s -> %s", m.kind, m.src, m.dest))
	}
	return out
}

// Mounts exposes the mount plan for tests without leaking the type.
func (b *Backend) Mounts(ir *policy.IR, deny []policy.DenyEntry) ([]string, error) {
	mounts, _, _, err := b.mounts(ir, deny)
	if err != nil {
		return nil, err
	}
	return DescribeMounts(mounts), nil
}
