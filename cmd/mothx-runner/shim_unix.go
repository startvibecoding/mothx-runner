//go:build !windows

package main

import "syscall"

// execTarget replaces the current process with the target command.
func execTarget(argv []string, env []string) error {
	return syscall.Exec(argv[0], argv, env)
}
