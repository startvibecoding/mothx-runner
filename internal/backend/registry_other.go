//go:build !linux && !darwin && !windows && !openbsd && !freebsd

// Package backend builds the default platform chain.
//
// No platform-specific backend is implemented yet for this operating system
// (the BSDs follow), so the chain contains only the none backend and selection
// reports the missing capabilities instead of pretending to sandbox anything.
package backend

import (
	"github.com/startvibecoding/mothx-runner/internal/backend/none"
	"github.com/startvibecoding/mothx-runner/internal/confine"
)

// DefaultChain returns the ordered backend chain for this platform.
func DefaultChain(Config) []confine.Backend {
	return []confine.Backend{
		none.New(),
	}
}
