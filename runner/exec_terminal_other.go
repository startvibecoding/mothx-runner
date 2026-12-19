//go:build !linux

package runner

import (
	"errors"
	"github.com/startvibecoding/mothx-runner/internal/exec"
)

func openExecTerminal() (*exec.Terminal, error) {
	return nil, errors.New("exec-server PTY requires Linux")
}
