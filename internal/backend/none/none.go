// Package none implements the backend that applies no OS-level boundary.
//
// It exists so that "no sandbox" is an explicit, reportable choice rather
// than a missing case, and so that fail modes have somewhere to degrade to.
package none

import (
	"context"

	"github.com/startvibecoding/mothx-runner/internal/confine"
	"github.com/startvibecoding/mothx-runner/internal/model"
)

// Backend applies no restrictions.
type Backend struct{}

// New returns the none backend.
func New() *Backend { return &Backend{} }

// Name implements confine.Backend.
func (b *Backend) Name() string { return "none" }

// IsNone marks this backend so that chain selection never probes it.
func (b *Backend) IsNone() bool { return true }

// Caps implements confine.Backend: nothing is enforced.
func (b *Backend) Caps() model.Caps { return model.Caps{} }

// Probe implements confine.Backend.
func (b *Backend) Probe(context.Context) error { return nil }

// Confine returns the command unchanged.
func (b *Backend) Confine(_ context.Context, req confine.Request) (*confine.ConfinedArgv, error) {
	return &confine.ConfinedArgv{
		Argv:        append([]string{}, req.Argv...),
		Backend:     b.Name(),
		Enforcement: model.EnforcementNone,
		Tag:         req.Tag,
	}, nil
}
