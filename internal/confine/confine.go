// Package confine defines the seam between policy and process start.
//
// A backend never starts a process. It returns a ConfinedArgv: the argv to
// execute, how much of the policy it actually enforces, and the data the
// upper layers need to tell "the sandbox denied this" apart from "the command
// failed on its own" without knowing any platform dialect.
package confine

import (
	"context"

	"github.com/startvibecoding/mothx-runner/internal/model"
	"github.com/startvibecoding/mothx-runner/internal/policy"
	"github.com/startvibecoding/mothx-runner/internal/shim"
)

// Request is everything a backend needs to build a confined argv.
type Request struct {
	// IR is the normalised policy.
	IR *policy.IR
	// Deny is the forced deny set resolved for this command.
	Deny []policy.DenyEntry
	// Argv is the already-built command argv (shell plus arguments). The
	// backend wraps it; it never rewrites the command itself.
	Argv []string
	// Env is the final environment for the child process.
	Env []string
	// Dir is the working directory the command should start in. Backends
	// that change the root (for example FreeBSD jail) must preserve it.
	Dir string
	// Tag is a random per-command identifier used by violation attribution.
	Tag string
}

// ConfinedArgv is the result of confining a command.
type ConfinedArgv struct {
	// Argv is the full argv to execute.
	Argv []string
	// Backend names the backend that produced the argv.
	Backend string
	// Enforcement reports how much of the policy is enforced.
	Enforcement model.Enforcement
	// Gaps lists the dimensions that are not enforced.
	Gaps []string
	// DenialSignatures match the output produced when the kernel denies an
	// operation.
	DenialSignatures []model.Signature
	// RunnerFailureRules match the output produced when the launcher itself
	// fails.
	RunnerFailureRules []model.FailureRule
	// Degradations records anything the backend could not do as requested.
	Degradations []model.Degradation
	// Cleanup releases resources (temporary files, descriptors). It is safe
	// to call more than once.
	Cleanup []func()
	// Tag is the attribution tag for this command.
	Tag string
	// Shim, when set, asks the runner to apply process restrictions through
	// the shim before starting the argv. It is how a backend that cannot
	// launch a process (landlock) contributes its restrictions.
	Shim *shim.Spec
}

// Backend confines commands for one platform mechanism.
type Backend interface {
	// Name identifies the backend.
	Name() string
	// Caps reports which dimensions the backend can enforce.
	Caps() model.Caps
	// Probe runs a functional probe against the real profile.
	Probe(ctx context.Context) error
	// Confine builds the argv for one command.
	Confine(ctx context.Context, req Request) (*ConfinedArgv, error)
}

// NoneMarker is implemented by the "none" backend so that chain selection can
// skip probing it.
type NoneMarker interface {
	IsNone() bool
}
