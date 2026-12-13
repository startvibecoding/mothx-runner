//go:build windows

package main

import "errors"

// execTarget is not implemented on Windows: process limits there belong to
// Job Objects (phase P2), and the shim refuses to run without them.
func execTarget(argv []string, env []string) error {
	return errors.New("the shim is not supported on windows")
}
