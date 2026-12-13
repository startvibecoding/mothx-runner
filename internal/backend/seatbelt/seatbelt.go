// Package seatbelt confines commands with macOS sandbox-exec.
//
// The default profile is a write scope: everything is allowed except writes,
// and writes are re-enabled only for the writable roots. Reads, process
// execution and the network stay unrestricted by design (see the design
// document §1.0); a stricter deny-default profile is a later option.
//
// The package builds on every platform so that profile generation is unit
// testable everywhere; Probe and Confine refuse to run off macOS.
package seatbelt

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/startvibecoding/mothx-runner/internal/confine"
	"github.com/startvibecoding/mothx-runner/internal/model"
	"github.com/startvibecoding/mothx-runner/internal/policy"
)

// launcher is hard-coded so that a malicious binary earlier in PATH cannot
// replace the sandbox launcher.
const launcher = "/usr/bin/sandbox-exec"

// Backend confines commands with Seatbelt.
type Backend struct{}

// New returns the Seatbelt backend.
func New() *Backend { return &Backend{} }

// Name implements confine.Backend.
func (b *Backend) Name() string { return "sandbox-exec" }

// Caps implements confine.Backend.
//
// ProcTree is false: Seatbelt has no pid namespace, so descendant cleanup is
// the executor's job (process group).
func (b *Backend) Caps() model.Caps {
	return model.Caps{WriteScope: true, DenyEntries: true, DenyExec: true}
}

// Probe runs a real profile rather than checking that the binary exists.
func (b *Backend) Probe(ctx context.Context) error {
	if runtime.GOOS != "darwin" {
		return errors.New("sandbox-exec is only available on macOS")
	}
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	cmd := exec.CommandContext(probeCtx, launcher, "-p", "(version 1)(allow default)", "--", "/usr/bin/true")
	out, err := cmd.CombinedOutput()
	if err != nil {
		reason := strings.TrimSpace(string(out))
		if reason == "" {
			return fmt.Errorf("sandbox-exec probe failed: %w", err)
		}
		return fmt.Errorf("sandbox-exec probe failed: %w: %s", err, reason)
	}
	return nil
}

// Confine builds the sandbox-exec argv for one command.
func (b *Backend) Confine(_ context.Context, req confine.Request) (*confine.ConfinedArgv, error) {
	ir := req.IR
	if ir.Mode == model.ModeNone {
		return nil, errors.New("seatbelt backend cannot serve mode none")
	}
	if runtime.GOOS != "darwin" {
		return nil, errors.New("sandbox-exec is only available on macOS")
	}
	if _, err := os.Stat(launcher); err != nil {
		return nil, fmt.Errorf("seatbelt launcher: %w", err)
	}

	profile, params, err := buildProfile(ir, req.Deny, req.Tag)
	if err != nil {
		return nil, err
	}

	args := []string{launcher, "-p", profile}
	for _, param := range params {
		args = append(args, "-D", param)
	}
	args = append(args, "--")
	args = append(args, req.Argv...)

	return &confine.ConfinedArgv{
		Argv:               args,
		Backend:            b.Name(),
		Enforcement:        model.EnforcementFull,
		DenialSignatures:   denialSignatures(),
		RunnerFailureRules: runnerFailureRules(),
		Tag:                req.Tag,
	}, nil
}

// buildProfile renders the SBPL profile and the -D parameters.
//
// Paths are passed as parameters instead of being interpolated into the
// profile text, so no path can break out of its s-expression. Rules are
// emitted in evaluation order: Seatbelt lets a later rule win, so the global
// write deny comes first, writable roots re-enable writes, and the deny
// entries come last.
func buildProfile(ir *policy.IR, deny []policy.DenyEntry, tag string) (string, []string, error) {
	var profile strings.Builder
	var params []string

	param := func(prefix, path string) string {
		name := fmt.Sprintf("%s%d", prefix, len(params))
		params = append(params, name+"="+path)
		return name
	}

	profile.WriteString("(version 1)\n")
	if tag != "" {
		// The tag exists so that deny events can be attributed to a command
		// through the system log. Whether the kernel echoes it is unverified
		// and must be confirmed before violation attribution relies on it.
		profile.WriteString("; mothx-runner tag: " + tag + "\n")
	}
	profile.WriteString("(allow default)\n")
	profile.WriteString("(deny file-write*)\n")
	profile.WriteString("(allow file-write* (literal \"/dev/null\"))\n")

	for _, path := range policy.AllWritable(ir) {
		name := param("W", path)
		profile.WriteString(fmt.Sprintf("(allow file-write* (subpath (param %q)))\n", name))
	}

	for _, entry := range deny {
		switch entry.Disposition {
		case policy.DispReadOnly:
			name := param("R", entry.Path)
			profile.WriteString(fmt.Sprintf("(deny file-write* (subpath (param %q)))\n", name))
		case policy.DispMask:
			name := param("M", entry.Path)
			profile.WriteString(fmt.Sprintf("(deny file-read* file-write* (subpath (param %q)))\n", name))
		case policy.DispDenyExec:
			name := param("X", entry.Path)
			profile.WriteString(fmt.Sprintf("(deny process-exec (literal (param %q)))\n", name))
		}
	}

	return profile.String(), params, nil
}

func denialSignatures() []model.Signature {
	return []model.Signature{
		{Match: "Operation not permitted", Stream: "stderr"},
		{Match: "Permission denied", Stream: "stderr"},
	}
}

func runnerFailureRules() []model.FailureRule {
	return []model.FailureRule{
		{Match: "sandbox-exec: "},
	}
}
