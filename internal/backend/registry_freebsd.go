//go:build freebsd

// Package backend builds the default platform chain.
package backend

import (
	"github.com/startvibecoding/mothx-runner/internal/backend/freebsdjail"
	"github.com/startvibecoding/mothx-runner/internal/backend/none"
	"github.com/startvibecoding/mothx-runner/internal/confine"
)

// DefaultChain returns the ordered backend chain for FreeBSD.
func DefaultChain(Config) []confine.Backend {
	return []confine.Backend{
		freebsdjail.New(),
		none.New(),
	}
}
