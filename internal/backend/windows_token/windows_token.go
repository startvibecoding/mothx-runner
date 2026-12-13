// Package windows_token confines commands with a write-restricted token, a
// low integrity level, DACL grants and a Job Object.
//
// The backend does not start the process itself: Windows needs an extended
// CreateProcess and a Job Object assignment before the target resumes, which
// the shim helper performs. The backend contributes a structured
// shim.WindowsSpec, so no policy is ever rendered into a command line.
//
// Enforcement is deliberately partial. NTFS hard links can alias an
// authorized file outside the workspace, reads are not restricted, and files
// whose ACL was changed by an AppContainer package SID may be unreadable to a
// low-integrity child. Those gaps are reported, not hidden.
package windows_token

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/startvibecoding/mothx-runner/internal/confine"
	"github.com/startvibecoding/mothx-runner/internal/model"
	"github.com/startvibecoding/mothx-runner/internal/policy"
	"github.com/startvibecoding/mothx-runner/internal/shim"
	"github.com/startvibecoding/mothx-runner/internal/winsid"
)

// Backend confines commands on Windows.
type Backend struct {
	helperPath string
}

// New returns the Windows token backend. An empty helperPath makes it look
// for the mothx-runner helper in PATH.
func New(helperPath string) *Backend {
	return &Backend{helperPath: helperPath}
}

// Name implements confine.Backend.
func (b *Backend) Name() string { return "windows-token" }

// Caps implements confine.Backend.
//
// ReadScope and Network stay false: reads are unrestricted and the network is
// never isolated. ProcTree is true because descendants are contained by the
// Job Object.
func (b *Backend) Caps() model.Caps {
	return model.Caps{
		WriteScope:  true,
		DenyEntries: true,
		DenyExec:    true,
		ProcTree:    true,
	}
}

// Probe launches a minimal command through the real token/Job path.
func (b *Backend) Probe(ctx context.Context) error {
	if runtime.GOOS != "windows" {
		return errors.New("windows-token is only available on Windows")
	}
	probeCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	dir, err := os.MkdirTemp("", "mothx-winprobe-")
	if err != nil {
		return fmt.Errorf("create probe dir: %w", err)
	}
	defer os.RemoveAll(dir)

	sid, err := winsid.Derive(dir, winsid.KindWrite)
	if err != nil {
		return err
	}
	spec := shim.Spec{Windows: &shim.WindowsSpec{
		WriteRoots: []shim.WindowsWriteRoot{{Path: dir, SID: sid}},
	}}
	encoded, err := spec.Encode()
	if err != nil {
		return err
	}
	helper, err := shim.ResolveHelper(b.helperPath)
	if err != nil {
		return err
	}
	target, err := windowsCmd()
	if err != nil {
		return err
	}
	argv, err := shim.Wrap(helper, spec, []string{target, "/c", "exit 0"})
	if err != nil {
		return err
	}

	cmd := exec.CommandContext(probeCtx, argv[0], argv[1:]...)
	cmd.Env = append(os.Environ(), shim.SpecEnv+"="+encoded)
	out, err := cmd.CombinedOutput()
	if err != nil {
		reason := strings.TrimSpace(string(out))
		if reason == "" {
			return fmt.Errorf("windows-token probe failed: %w", err)
		}
		return fmt.Errorf("windows-token probe failed: %w: %s", err, reason)
	}
	return nil
}

// Confine builds the shim request for one command.
func (b *Backend) Confine(_ context.Context, req confine.Request) (*confine.ConfinedArgv, error) {
	ir := req.IR
	if ir.Mode == model.ModeNone {
		return nil, errors.New("windows-token backend cannot serve mode none")
	}
	if runtime.GOOS != "windows" {
		return nil, errors.New("windows-token is only available on Windows")
	}

	roots, err := writeRoots(ir)
	if err != nil {
		return nil, err
	}

	denies, gaps, degradations, err := resolveDenies(req.Deny)
	if err != nil {
		return nil, err
	}
	// The known Windows gaps are always reported, even when no deny entry
	// exercises them: an agent must not read "full" into a partial boundary.
	gaps = append(gaps, "hardlink-alias", "read-unrestricted", "appcontainer-acl-read", "integrity-not-low")
	degradations = append(degradations,
		model.Degradation{
			Code:      "windows-token-partial",
			Dimension: "filesystem",
			Reason:    "NTFS hard links can alias an authorized file outside the workspace; reads are not restricted; low-integrity children may be unable to read trees whose ACL includes an AppContainer package SID",
			Severity:  model.SeverityWarn,
		},
		model.Degradation{
			Code:      "windows-token-integrity",
			Dimension: "integrity",
			Reason:    "the token keeps the user's medium integrity level: lowering it would block writes to pre-existing medium-integrity workspace files unless their mandatory labels are lowered (SeSecurityPrivilege); the write scope is enforced by the write-restricted SID and DACL instead",
			Severity:  model.SeverityWarn,
		},
	)

	spec := &shim.WindowsSpec{
		WriteRoots: roots.Write,
		ReadOnly:   denies.ReadOnly,
		Mask:       denies.Mask,
		DenyExec:   denies.DenyExec,
		// Keep the current integrity level. Lowering it to Low is a
		// hardening step, but a Low token cannot write to pre-existing
		// medium-integrity workspace files unless their mandatory labels are
		// also lowered, which requires SeSecurityPrivilege. The write scope
		// itself rests on the write-restricted SID and the DACL, so the
		// backend reports the missing integrity downgrade as a gap instead of
		// breaking workspace writes. This is one of the platform facts the
		// design document asks Windows CI to verify.
		Integrity: "medium",
	}

	return &confine.ConfinedArgv{
		Argv:               append([]string{}, req.Argv...),
		Backend:            b.Name(),
		Enforcement:        model.EnforcementPartial,
		Gaps:               dedupe(gaps),
		DenialSignatures:   denialSignatures(),
		RunnerFailureRules: []model.FailureRule{{Match: "mothx-runner/shim: "}},
		Degradations:       degradations,
		Tag:                req.Tag,
		Shim:               &shim.Spec{Windows: spec},
	}, nil
}

type rootSet struct {
	Write []shim.WindowsWriteRoot
}

func writeRoots(ir *policy.IR) (*rootSet, error) {
	set := &rootSet{}
	seen := map[string]bool{}
	add := func(path string, kind winsid.Kind) error {
		if seen[path] {
			return nil
		}
		if _, err := os.Lstat(path); err != nil {
			return fmt.Errorf("writable path %s: %w", path, err)
		}
		sid, err := winsid.Derive(path, kind)
		if err != nil {
			return err
		}
		seen[path] = true
		set.Write = append(set.Write, shim.WindowsWriteRoot{Path: path, SID: sid})
		return nil
	}
	for _, root := range policy.WritableRoots(ir) {
		if err := add(root, winsid.KindWrite); err != nil {
			return nil, err
		}
	}
	for _, path := range policy.TaskWritable(ir) {
		if err := add(path, winsid.KindScratch); err != nil {
			return nil, err
		}
	}
	return set, nil
}

type denySet struct {
	ReadOnly []string
	Mask     []string
	DenyExec []string
}

func resolveDenies(entries []policy.DenyEntry) (*denySet, []string, []model.Degradation, error) {
	set := &denySet{}
	var gaps []string
	var degradations []model.Degradation

	for _, entry := range entries {
		exists, err := ensureDenyPath(entry)
		if err != nil {
			return nil, nil, nil, err
		}
		if !exists {
			gaps = append(gaps, "deny-carveout-absent")
			degradations = append(degradations, model.Degradation{
				Code:      "deny-carveout-absent",
				Dimension: "deny",
				Reason:    fmt.Sprintf("protected path %s does not exist and cannot be pre-materialized; a file created at that path during this command is not denied", entry.Path),
				Severity:  model.SeverityWarn,
			})
			continue
		}
		switch entry.Disposition {
		case policy.DispReadOnly:
			set.ReadOnly = append(set.ReadOnly, entry.Path)
		case policy.DispMask:
			set.Mask = append(set.Mask, entry.Path)
		case policy.DispDenyExec:
			set.DenyExec = append(set.DenyExec, entry.Path)
		}
	}
	return set, gaps, degradations, nil
}

// ensureDenyPath pre-materializes the directory-shaped governance paths so the
// deny ACE has an object to attach to. A missing file is reported as a gap
// instead of being invented: creating .mcp.json or a startup script would
// itself change the workspace.
func ensureDenyPath(entry policy.DenyEntry) (bool, error) {
	if _, err := os.Lstat(entry.Path); err == nil {
		return true, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if entry.Category != policy.CategoryPersistence {
		return false, nil
	}
	base := filepath.Base(entry.Path)
	parent := filepath.Base(filepath.Dir(entry.Path))
	if (base == "hooks" && parent == ".git") || base == ".mothx" {
		if err := os.MkdirAll(entry.Path, 0o755); err != nil {
			return false, err
		}
		return true, nil
	}
	return false, nil
}

func denialSignatures() []model.Signature {
	// Windows system messages are localized by the OS UI language, not by
	// LC_MESSAGES. Match the common English and Chinese forms; precise
	// attribution remains a later phase.
	return []model.Signature{
		{Match: "Access is denied", Stream: "stderr"},
		{Match: "拒绝访问", Stream: "stderr"},
		{Match: "访问被拒绝", Stream: "stderr"},
		{Match: "对路径", Stream: "stderr"},
		{Match: "Access to the path", Stream: "stderr"},
		{Match: "UnauthorizedAccessException", Stream: "stderr"},
		{Match: "Permission denied", Stream: "stderr"},
		{Match: "denied", Stream: "stderr"},
		{Match: "拒绝", Stream: "stderr"},
		{Match: "拒否", Stream: "stderr"},
		{Match: "거부", Stream: "stderr"},
	}
}

func windowsCmd() (string, error) {
	root := os.Getenv("SystemRoot")
	if root == "" {
		return "", errors.New("SystemRoot is not set")
	}
	cmd := filepath.Join(root, "System32", "cmd.exe")
	if _, err := os.Stat(cmd); err != nil {
		return "", fmt.Errorf("cmd.exe: %w", err)
	}
	return cmd, nil
}

func dedupe(list []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(list))
	for _, item := range list {
		if seen[item] {
			continue
		}
		seen[item] = true
		out = append(out, item)
	}
	return out
}
