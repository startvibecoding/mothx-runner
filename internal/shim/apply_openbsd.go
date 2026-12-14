//go:build openbsd

package shim

import (
	"fmt"
	"syscall"

	"golang.org/x/sys/unix"
)

var resources = map[string]int{
	"nofile": syscall.RLIMIT_NOFILE,
	"fsize":  syscall.RLIMIT_FSIZE,
	"cpu":    syscall.RLIMIT_CPU,
	"core":   syscall.RLIMIT_CORE,
}

// Apply applies resource limits, the unveil table and pledge promises.
func Apply(spec Spec) error {
	if err := spec.Validate(); err != nil {
		return err
	}
	for _, limit := range spec.RLimits {
		resource, ok := resources[limit.Resource]
		if !ok {
			return fmt.Errorf("resource %q is not supported on openbsd", limit.Resource)
		}
		if err := syscall.Setrlimit(resource, &syscall.Rlimit{Cur: limit.Soft, Max: limit.Hard}); err != nil {
			return fmt.Errorf("setrlimit %s: %w", limit.Resource, err)
		}
	}
	for _, rule := range spec.Unveil {
		if err := unix.Unveil(rule.Path, rule.Permissions); err != nil {
			return fmt.Errorf("unveil %s: %w", rule.Path, err)
		}
	}
	if len(spec.Unveil) > 0 {
		if err := unix.UnveilBlock(); err != nil {
			return fmt.Errorf("unveil block: %w", err)
		}
	}
	if spec.Pledge != "" {
		// The helper is a Go process: its runtime threads may still issue
		// syscalls that the command itself does not. The "error" promise makes
		// those return ENOSYS instead of killing the process, while execpromises
		// hand the intended promises to the exec'd command.
		if err := unix.Pledge(spec.Pledge+" error", spec.Pledge); err != nil {
			return fmt.Errorf("pledge: %w", err)
		}
	}
	return nil
}
