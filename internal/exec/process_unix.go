//go:build !windows

package exec

import (
	"os"
	"os/exec"
	"syscall"
)

// setProcAttr puts the child in its own session and process group, so that
// the whole tree can be signalled at once and cannot keep the parent's
// terminal or process group busy.
func setProcAttr(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}

// softKill asks the whole process group to terminate.
func softKill(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM); err != nil {
		return cmd.Process.Signal(syscall.SIGTERM)
	}
	return nil
}

// hardKill kills the whole process group.
func hardKill(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil {
		return cmd.Process.Kill()
	}
	return nil
}

// signalFrom returns the signal that terminated the process, or 0.
func signalFrom(state *os.ProcessState) int {
	if state == nil {
		return 0
	}
	if status, ok := state.Sys().(syscall.WaitStatus); ok && status.Signaled() {
		return int(status.Signal())
	}
	return 0
}

// treeKill reports that descendants are contained by this platform
// implementation.
const treeKill = true
