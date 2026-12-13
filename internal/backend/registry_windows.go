//go:build windows

// Package backend builds the default platform chain.
package backend

import (
	"github.com/startvibecoding/mothx-runner/internal/backend/none"
	"github.com/startvibecoding/mothx-runner/internal/backend/windows_token"
	"github.com/startvibecoding/mothx-runner/internal/confine"
)

// DefaultChain returns the ordered backend chain for Windows.
//
// The token backend is the L1 boundary (write-restricted token + low
// integrity + DACL + Job Object). The none backend is last so that fail
// modes have somewhere to degrade to; it never satisfies a security
// request.
func DefaultChain(cfg Config) []confine.Backend {
	return []confine.Backend{
		windows_token.New(cfg.HelperPath),
		none.New(),
	}
}
