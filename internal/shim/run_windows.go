//go:build windows

package shim

// Run applies the Windows token/ACL/Job restrictions and launches the target.
//
// Windows has no exec, so unlike the Unix implementation this call waits for
// the target and returns its exit code. The launcher is the shim helper itself:
// it runs with the user's normal token, which is what lets it change the
// workspace ACLs and create the restricted token before the target starts.
func Run(spec Spec, argv []string, env []string) (int, error) {
	return runWindows(spec, argv, env)
}
