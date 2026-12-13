//go:build linux

// Package linuxlandlock confines commands with Landlock.
//
// Landlock is the fallback for Linux hosts where bubblewrap cannot run (no
// user namespaces, restricted containers). It is allow-list only: writes are
// permitted beneath the writable roots and denied everywhere else, while
// reads and execution stay unrestricted.
//
// It cannot express a read-only carve-out inside an allowed root -- not for
// .git/config, not for container sockets. That is a property of Landlock
// (rules inside one layer are unioned), so this backend reports a partial
// enforcement and lists the gap instead of pretending the policy is complete.
package linuxlandlock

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
	"github.com/startvibecoding/mothx-runner/internal/shim"
)

// Backend confines commands with Landlock through the shim helper.
type Backend struct {
	helperPath string
}

// New returns a Landlock backend. An empty helperPath makes it look the
// helper up in PATH.
func New(helperPath string) *Backend {
	return &Backend{helperPath: helperPath}
}

// Name implements confine.Backend.
func (b *Backend) Name() string { return "landlock" }

// Caps implements confine.Backend.
//
// DenyEntries is false: Landlock cannot restrict a path inside an allowed
// hierarchy. The gap is reported, never hidden.
func (b *Backend) Caps() model.Caps {
	return model.Caps{WriteScope: true, ProcTree: true}
}

// Probe applies a real Landlock layer to a minimal command.
func (b *Backend) Probe(ctx context.Context) error {
	helper, err := shim.ResolveHelper(b.helperPath)
	if err != nil {
		return err
	}

	root, err := os.MkdirTemp("", "mothx-landlock-probe-")
	if err != nil {
		return fmt.Errorf("landlock probe: %w", err)
	}
	defer os.RemoveAll(root)

	spec := shim.Spec{Landlock: &shim.LandlockSpec{WriteRoots: []string{root}}}
	encoded, err := spec.Encode()
	if err != nil {
		return err
	}

	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	cmd := exec.CommandContext(probeCtx, helper, "shim", "--", "/bin/sh", "-c", "echo ok")
	cmd.Env = append(os.Environ(), shim.SpecEnv+"="+encoded)
	out, err := cmd.CombinedOutput()
	if err != nil {
		reason := strings.TrimSpace(string(out))
		if reason == "" {
			reason = err.Error()
		}
		return fmt.Errorf("landlock probe failed: %s", reason)
	}
	return nil
}

// Confine builds the shim request for one command.
func (b *Backend) Confine(_ context.Context, req confine.Request) (*confine.ConfinedArgv, error) {
	ir := req.IR
	if ir.Mode == model.ModeNone {
		return nil, errors.New("landlock backend cannot serve mode none")
	}

	writeRoots := policy.AllWritable(ir)
	for _, root := range writeRoots {
		if root == "/" {
			return nil, errors.New("refusing to make the filesystem root writable")
		}
		if _, err := os.Lstat(root); err != nil {
			return nil, fmt.Errorf("writable path %s: %w", root, err)
		}
	}

	spec := &shim.Spec{Landlock: &shim.LandlockSpec{WriteRoots: writeRoots}}

	var gaps []string
	var degradations []model.Degradation
	if len(req.Deny) > 0 {
		gaps = []string{"deny-entries"}
		degradations = append(degradations, model.Degradation{
			Code:      "landlock-deny-carveout",
			Dimension: "deny",
			Reason:    "landlock rules inside one layer are unioned, so a read-only path inside an allowed root cannot be expressed; the protected paths are not enforced by this backend",
			Severity:  model.SeverityWarn,
		})
	}

	enforcement := model.EnforcementFull
	if len(gaps) > 0 {
		enforcement = model.EnforcementPartial
	}

	return &confine.ConfinedArgv{
		Argv:               append([]string{}, req.Argv...),
		Backend:            b.Name(),
		Enforcement:        enforcement,
		Gaps:               gaps,
		DenialSignatures:   denialSignatures(),
		RunnerFailureRules: []model.FailureRule{{Match: "mothx-runner/shim: "}},
		Degradations:       degradations,
		Tag:                req.Tag,
		Shim:               spec,
	}, nil
}

// denialSignatures describe what a denied operation looks like: the errno
// text printed by the program inside the sandbox.
func denialSignatures() []model.Signature {
	return []model.Signature{
		{Match: "Read-only file system", Stream: "stderr"},
		{Match: "Permission denied", Stream: "stderr"},
		{Match: "Operation not permitted", Stream: "stderr"},
	}
}
