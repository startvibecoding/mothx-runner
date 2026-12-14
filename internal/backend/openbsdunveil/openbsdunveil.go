// Package openbsdunveil confines commands with OpenBSD unveil(2) and pledge(2).
//
// The backend contributes a shim spec: the runner's helper process applies the
// unveil table, locks it, pledges, and then execs the shell. OpenBSD has no
// mount namespace, so paths keep their host spelling; more specific unveil
// rules may add or remove permissions from an earlier rule.
package openbsdunveil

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

// pledgePromises is deliberately broad: unveil is the path boundary, while
// pledge removes whole classes of syscalls the shell does not need. The
// promises below cover normal shells, build tools, DNS/TLS and Unix sockets;
// network isolation is not a goal of this project.
const pledgePromises = "stdio rpath wpath cpath dpath inet dns unix proc exec prot_exec tty fattr chown flock getpw id ps"

// Backend confines commands on OpenBSD.
type Backend struct {
	helperPath string
}

// New returns the OpenBSD unveil backend. An empty helperPath makes it look
// for the mothx-runner helper in PATH.
func New(helperPath string) *Backend { return &Backend{helperPath: helperPath} }

// Name implements confine.Backend.
func (b *Backend) Name() string { return "openbsd-unveil" }

// Caps implements confine.Backend.
func (b *Backend) Caps() model.Caps {
	return model.Caps{WriteScope: true, DenyEntries: true, DenyExec: true}
}

// Probe applies a minimal unveil/pledge profile to a real command.
func (b *Backend) Probe(ctx context.Context) error {
	helper, err := shim.ResolveHelper(b.helperPath)
	if err != nil {
		return err
	}
	spec := shim.Spec{
		Unveil: []shim.UnveilPath{{Path: "/", Permissions: "rx"}},
		Pledge: pledgePromises,
	}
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
		return fmt.Errorf("openbsd unveil probe failed: %s", reason)
	}
	return nil
}

// Confine builds the unveil table for one command.
func (b *Backend) Confine(_ context.Context, req confine.Request) (*confine.ConfinedArgv, error) {
	ir := req.IR
	if ir.Mode == model.ModeNone {
		return nil, errors.New("openbsd unveil backend cannot serve mode none")
	}

	// Read and execute everything; writes are added only for the writable
	// roots. More specific rules below can remove permissions again.
	rules := []shim.UnveilPath{{Path: "/", Permissions: "rx"}}
	for _, path := range policy.AllWritable(ir) {
		rules = append(rules, shim.UnveilPath{Path: path, Permissions: "rwxc"})
	}
	for _, entry := range req.Deny {
		switch entry.Disposition {
		case policy.DispReadOnly:
			rules = append(rules, shim.UnveilPath{Path: entry.Path, Permissions: "rx"})
		case policy.DispMask:
			rules = append(rules, shim.UnveilPath{Path: entry.Path, Permissions: ""})
		case policy.DispDenyExec:
			// Readable, but not executable.
			rules = append(rules, shim.UnveilPath{Path: entry.Path, Permissions: "r"})
		}
	}

	spec := shim.Spec{Unveil: rules, Pledge: pledgePromises}
	return &confine.ConfinedArgv{
		Argv:               req.Argv,
		Backend:            b.Name(),
		Enforcement:        model.EnforcementPartial,
		Gaps:               []string{"hardlink-alias"},
		DenialSignatures:   denialSignatures(),
		RunnerFailureRules: runnerFailureRules(),
		Shim:               &spec,
		Tag:                req.Tag,
	}, nil
}

func denialSignatures() []model.Signature {
	return []model.Signature{
		{Match: "Permission denied", Stream: "stderr"},
		{Match: "Operation not permitted", Stream: "stderr"},
	}
}

func runnerFailureRules() []model.FailureRule {
	// Do not use the bare "mothx-runner/shim: " prefix here: a policy denial
	// of exec also prints "mothx-runner/shim: permission denied". Only errors
	// emitted while applying the spec mean the launcher itself failed.
	return []model.FailureRule{
		{Match: "mothx-runner/shim: unveil "},
		{Match: "mothx-runner/shim: unveil block"},
		{Match: "mothx-runner/shim: pledge"},
		{Match: "mothx-runner/shim: setrlimit"},
		{Match: "mothx-runner/shim: resource "},
	}
}
