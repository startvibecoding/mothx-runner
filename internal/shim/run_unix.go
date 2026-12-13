//go:build !windows

package shim

import "syscall"

// Run applies the spec and replaces the current process with argv.
//
// On platforms with exec there is no helper process left behind: the shim
// becomes the target. It returns only on failure.
func Run(spec Spec, argv []string, env []string) (int, error) {
	if err := Apply(spec); err != nil {
		return 0, err
	}
	return 0, execTarget(argv, env)
}

// execTarget replaces the current process with the target command.
func execTarget(argv []string, env []string) error {
	return syscall.Exec(argv[0], argv, env)
}
