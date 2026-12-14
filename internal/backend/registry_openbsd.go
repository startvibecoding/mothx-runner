//go:build openbsd

// Package backend builds the default platform chain.
package backend

import (
	"github.com/startvibecoding/mothx-runner/internal/backend/none"
	"github.com/startvibecoding/mothx-runner/internal/backend/openbsdunveil"
	"github.com/startvibecoding/mothx-runner/internal/confine"
)

// DefaultChain returns the ordered backend chain for OpenBSD.
func DefaultChain(cfg Config) []confine.Backend {
	return []confine.Backend{
		openbsdunveil.New(cfg.HelperPath),
		none.New(),
	}
}
