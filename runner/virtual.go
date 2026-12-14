// Virtual file commands are the opt-in translation layer from the design
// document §7.6: a structured read/write is translated into a fixed POSIX
// primitive and executed through the normal ConfinedArgv path. Paths are
// passed as positional arguments to a fixed script, never interpolated into
// shell text, so quoting cannot escape the command.
package runner

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/startvibecoding/mothx-runner/internal/model"
)

// maxVirtualReadBytes bounds an in-memory virtual read.
const maxVirtualReadBytes = 64 << 20

// ErrVirtualCommandsDisabled means the task policy did not opt in.
var ErrVirtualCommandsDisabled = errors.New("virtual commands are not enabled in this task policy")

// VirtualResult is a virtual read's data plus the underlying sandbox result.
type VirtualResult struct {
	Data   []byte  `json:"data,omitempty"`
	Result *Result `json:"result"`
}

func (t *Task) virtualAllowed() error {
	if !t.handle.PolicyInput().VirtualCommands {
		return ErrVirtualCommandsDisabled
	}
	if t.handle.Scope() != model.ScopeCommand {
		return errors.New("virtual commands are only available in scope=command")
	}
	if t.runner.opts.GOOS == "windows" {
		return errors.New("virtual commands are not implemented on Windows")
	}
	return nil
}

func (t *Task) virtualFiles() (in, out string, cleanup func(), err error) {
	scratch := t.Scratch()
	if scratch == "" {
		return "", "", nil, errors.New("this task has no scratch directory")
	}
	dir := filepath.Join(scratch, "virtual")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", nil, fmt.Errorf("create virtual command directory: %w", err)
	}
	tag, err := randomID("virt")
	if err != nil {
		return "", "", nil, err
	}
	in = filepath.Join(dir, tag+".in")
	out = filepath.Join(dir, tag+".out")
	cleanup = func() {
		_ = os.Remove(in)
		_ = os.Remove(out)
	}
	return in, out, cleanup, nil
}

// VirtualRead reads path inside the sandbox. Reads are unrestricted by
// contract, so this may read outside the workspace roots; mask entries and
// credential masks still apply.
func (t *Task) VirtualRead(ctx context.Context, path string) (*VirtualResult, error) {
	if err := t.virtualAllowed(); err != nil {
		return nil, err
	}
	if path == "" {
		return nil, errors.New("virtual read needs a path")
	}
	_, out, cleanup, err := t.virtualFiles()
	if err != nil {
		return nil, err
	}
	defer cleanup()

	res, err := t.Run(ctx, Request{Argv: []string{
		"/bin/sh", "-c", `/bin/cat "$1" > "$2"`, "mothx-virtual-read", path, out,
	}})
	if err != nil {
		return nil, err
	}
	vr := &VirtualResult{Result: res}
	if res.ExitCode != 0 {
		return vr, nil
	}
	info, err := os.Stat(out)
	if err != nil {
		return vr, fmt.Errorf("read virtual output: %w", err)
	}
	if info.Size() > maxVirtualReadBytes {
		return vr, fmt.Errorf("virtual read is larger than %d bytes", maxVirtualReadBytes)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		return vr, fmt.Errorf("read virtual output: %w", err)
	}
	vr.Data = data
	return vr, nil
}

// VirtualWrite writes data to path inside the sandbox. The write obeys the
// task's write scope, deny entries, credential masks and profile.
func (t *Task) VirtualWrite(ctx context.Context, path string, data []byte) (*Result, error) {
	if err := t.virtualAllowed(); err != nil {
		return nil, err
	}
	if path == "" {
		return nil, errors.New("virtual write needs a path")
	}
	in, _, cleanup, err := t.virtualFiles()
	if err != nil {
		return nil, err
	}
	defer cleanup()

	if err := os.WriteFile(in, data, 0o600); err != nil {
		return nil, fmt.Errorf("prepare virtual write: %w", err)
	}
	return t.Run(ctx, Request{Argv: []string{
		"/bin/sh", "-c", `/bin/cat "$1" > "$2"`, "mothx-virtual-write", in, path,
	}})
}
