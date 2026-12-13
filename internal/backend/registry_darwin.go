//go:build darwin

// Package backend builds the default platform chain.
package backend

import (
	"github.com/startvibecoding/mothx-runner/internal/backend/none"
	"github.com/startvibecoding/mothx-runner/internal/backend/seatbelt"
	"github.com/startvibecoding/mothx-runner/internal/confine"
)

// DefaultChain returns the ordered backend chain for this platform.
func DefaultChain(Config) []confine.Backend {
	return []confine.Backend{
		seatbelt.New(),
		none.New(),
	}
}
