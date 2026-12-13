//go:build linux

package shim

import (
	"fmt"
	"syscall"
)

// The standard library does not name every Linux resource limit, so the ones
// it omits are defined here. The numeric values are part of the Linux ABI and
// are identical on every architecture.
const (
	rlimitNproc     = 6
	prSetNoNewPrivs = 38
)

var resources = map[string]int{
	"nofile": syscall.RLIMIT_NOFILE,
	"fsize":  syscall.RLIMIT_FSIZE,
	"cpu":    syscall.RLIMIT_CPU,
	"as":     syscall.RLIMIT_AS,
	"nproc":  rlimitNproc,
	"core":   syscall.RLIMIT_CORE,
}

// Apply applies the spec to the current process.
//
// Address-space limits are applied last, immediately before the caller
// execs, because lowering RLIMIT_AS can make the helper's own allocations
// fail.
func Apply(spec Spec) error {
	if err := spec.Validate(); err != nil {
		return err
	}

	var deferred []RLimit
	for _, limit := range spec.RLimits {
		if limit.Resource == "as" {
			deferred = append(deferred, limit)
			continue
		}
		if err := applyOne(limit); err != nil {
			return err
		}
	}
	if spec.NoNewPrivs || spec.Landlock != nil {
		if err := setNoNewPrivs(); err != nil {
			return err
		}
	}
	if err := applyLandlock(spec.Landlock); err != nil {
		return err
	}
	for _, limit := range deferred {
		if err := applyOne(limit); err != nil {
			return err
		}
	}
	return nil
}

// setNoNewPrivs makes setuid binaries ineffective for the command. The
// standard library has no prctl wrapper, so the syscall is made directly.
func setNoNewPrivs() error {
	_, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0, 0, 0, 0)
	if errno != 0 {
		return fmt.Errorf("set no_new_privs: %w", errno)
	}
	return nil
}

func applyOne(limit RLimit) error {
	resource, ok := resources[limit.Resource]
	if !ok {
		return fmt.Errorf("resource %q is not supported on this platform", limit.Resource)
	}
	if err := syscall.Setrlimit(resource, &syscall.Rlimit{Cur: limit.Soft, Max: limit.Hard}); err != nil {
		return fmt.Errorf("setrlimit %s: %w", limit.Resource, err)
	}
	return nil
}
