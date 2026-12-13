//go:build linux

package backend

import (
	"github.com/startvibecoding/mothx-runner/internal/backend/linuxbwrap"
	"github.com/startvibecoding/mothx-runner/internal/backend/linuxlandlock"
	"github.com/startvibecoding/mothx-runner/internal/backend/none"
	"github.com/startvibecoding/mothx-runner/internal/confine"
)

// DefaultChain returns the ordered backend chain for this platform.
//
// bubblewrap is preferred: it can enforce the whole policy, including the
// read-only carve-outs. Landlock is the fallback for hosts without user
// namespaces; it enforces the write scope only and says so. The none backend
// is always last so that fail modes have somewhere to degrade to.
func DefaultChain(cfg Config) []confine.Backend {
	return []confine.Backend{
		linuxbwrap.New(""),
		linuxlandlock.New(cfg.HelperPath),
		none.New(),
	}
}
