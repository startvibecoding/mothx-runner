//go:build windows

package exec

import (
	"os"
	"os/exec"
)

// Windows process containment is not implemented yet: the plan is a Job Object
// with KILL_ON_JOB_CLOSE, a process limit and breakaway disabled (design
// document §6.5, phase P2).
//
// Until then only the direct child is terminated, which is reported through
// Outcome.TreeKilled so that callers never assume descendants were cleaned up.

func setProcAttr(cmd *exec.Cmd) {
	// CREATE_NEW_PROCESS_GROUP is added with the Job Object work.
}

func softKill(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	return cmd.Process.Kill()
}

func hardKill(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	return cmd.Process.Kill()
}

func signalFrom(state *os.ProcessState) int { return 0 }

const treeKill = false
