// Package exec runs a prepared argv and owns the process lifecycle: process
// tree containment, stream capture with a size cap, timeout, cancellation and
// the mapping from wait status to a result the upper layers can report.
//
// The executor knows nothing about sandboxes or shells: it receives an argv,
// an environment and a working directory. That is what lets one implementation
// serve every backend.
package exec

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/startvibecoding/mothx-runner/internal/model"
)

// Defaults applied when Options leaves a field unset.
const (
	DefaultMaxOutput   int64 = 1 << 20 // 1 MiB per stream
	DefaultGracePeriod       = 2 * time.Second
	DefaultWaitDelay         = 100 * time.Millisecond
)

// Options describes one process launch.
type Options struct {
	// Argv is the full command line. Argv[0] is resolved through PATH.
	Argv []string
	// Env is the complete environment for the child. nil inherits the
	// parent's environment.
	Env []string
	// Dir is the working directory.
	Dir string

	// Stdin is the child's standard input. nil means an immediately closed
	// stdin, so interactive commands cannot hang.
	Stdin    io.Reader
	Terminal *Terminal
	// Stdout and Stderr are optional sinks that receive the stream in
	// addition to the captured copy.
	Stdout io.Writer
	Stderr io.Writer

	// MaxOutput caps each captured stream. Zero means DefaultMaxOutput.
	MaxOutput int64
	// Timeout bounds the wall clock. Zero means no deadline.
	Timeout time.Duration
	// GracePeriod separates the soft kill from the hard kill.
	GracePeriod time.Duration
	// WaitDelay bounds how long to wait for inherited pipes after the
	// process exits.
	WaitDelay time.Duration

	// Cleanup releases resources (temporary scripts, descriptors). It runs
	// exactly once, after the process has stopped.
	Cleanup []func()
	// TreeContained reports that the launch mechanism itself contains the
	// descendant tree (Windows Job Object), even though this executor cannot
	// verify it with a Unix-style process-group kill.
	TreeContained bool
}

// Outcome is the result of a finished process.
type Outcome struct {
	ExitCode int
	Signal   int
	Reason   model.TermReason

	Stdout          []byte
	Stderr          []byte
	TruncatedStdout int64
	TruncatedStderr int64

	Duration time.Duration
	PID      int
	// TreeKilled reports whether descendants were contained and killed.
	TreeKilled bool
	// LaunchError carries the reason when Reason is launch-failed.
	LaunchError string
}

// Process is a running command.
type Process struct {
	cmd           *exec.Cmd
	opts          Options
	stdout        *limitedBuffer
	stderr        *limitedBuffer
	started       time.Time
	done          chan struct{}
	ctx           context.Context
	cancel        context.CancelFunc
	cleanup       sync.Once
	stopOnce      sync.Once
	drainTerminal func()

	mu      sync.Mutex
	outcome *Outcome
}

// PID returns the process id, or 0 before the process started.
func (p *Process) PID() int {
	if p.cmd == nil || p.cmd.Process == nil {
		return 0
	}
	return p.cmd.Process.Pid
}

// Done is closed once the process has stopped and the outcome is available.
func (p *Process) Done() <-chan struct{} { return p.done }

// Wait blocks until the process has stopped.
func (p *Process) Wait() *Outcome {
	<-p.done
	return p.Outcome()
}

// Outcome returns the result once the process has stopped.
func (p *Process) Outcome() *Outcome {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.outcome
}

// Kill terminates the process tree: a soft signal first, then a hard kill
// after the grace period. It is safe to call more than once.
func (p *Process) Kill() {
	p.cancel()
}

// Run starts a process and waits for it.
func Run(ctx context.Context, opts Options) (*Outcome, error) {
	proc, err := Start(ctx, opts)
	if err != nil {
		return nil, err
	}
	return proc.Wait(), nil
}

type Terminal struct {
	Master, Slave *os.File
}

// Start launches a process without waiting for it.
func Start(ctx context.Context, opts Options) (*Process, error) {
	if len(opts.Argv) == 0 {
		return nil, errors.New("empty argv")
	}
	if opts.MaxOutput <= 0 {
		opts.MaxOutput = DefaultMaxOutput
	}
	if opts.GracePeriod <= 0 {
		opts.GracePeriod = DefaultGracePeriod
	}
	if opts.WaitDelay <= 0 {
		opts.WaitDelay = DefaultWaitDelay
	}

	cmd := exec.Command(opts.Argv[0], opts.Argv[1:]...)
	cmd.Dir = opts.Dir
	cmd.Env = opts.Env
	setProcAttr(cmd)
	if opts.Stdin != nil {
		cmd.Stdin = opts.Stdin
	} else {
		cmd.Stdin = strings.NewReader("")
	}

	stdout := newLimitedBuffer(opts.MaxOutput)
	stderr := newLimitedBuffer(opts.MaxOutput)
	cmd.Stdout = tee(stdout, opts.Stdout)
	cmd.Stderr = tee(stderr, opts.Stderr)
	if term := opts.Terminal; term != nil {
		cmd.Stdin, cmd.Stdout, cmd.Stderr = term.Slave, term.Slave, term.Slave
	}
	cmd.WaitDelay = opts.WaitDelay

	if err := cmd.Start(); err != nil {
		runCleanup(opts.Cleanup)
		return nil, fmt.Errorf("start %s: %w", opts.Argv[0], err)
	}

	procCtx, cancel := context.WithCancel(ctx)
	p := &Process{
		cmd:     cmd,
		opts:    opts,
		stdout:  stdout,
		stderr:  stderr,
		started: time.Now(),
		done:    make(chan struct{}),
		ctx:     procCtx,
		cancel:  cancel,
	}
	if term := opts.Terminal; term != nil {
		_ = term.Slave.Close()
		drained := make(chan struct{})
		go func() {
			defer close(drained)
			_, _ = io.Copy(stdout, term.Master)
		}()
		p.drainTerminal = func() {
			timer := time.AfterFunc(opts.WaitDelay, func() { _ = term.Master.Close() })
			<-drained
			timer.Stop()
			_ = term.Master.Close()
		}
	}
	go p.supervise()
	return p, nil
}

func (p *Process) supervise() {
	defer close(p.done)
	defer cancel(p)

	waitErr := make(chan error, 1)
	go func() { waitErr <- p.cmd.Wait() }()

	var timeout <-chan time.Time
	if p.opts.Timeout > 0 {
		timer := time.NewTimer(p.opts.Timeout)
		defer timer.Stop()
		timeout = timer.C
	}

	select {
	case err := <-waitErr:
		p.finish(err, model.TermExited)
	case <-timeout:
		p.terminate(waitErr, model.TermTimeout)
	case <-p.ctx.Done():
		p.terminate(waitErr, model.TermCanceled)
	}
}

func (p *Process) terminate(waitErr <-chan error, reason model.TermReason) {
	p.stopOnce.Do(func() {
		_ = softKill(p.cmd)
	})
	select {
	case err := <-waitErr:
		p.finish(err, reason)
	case <-time.After(p.opts.GracePeriod):
		_ = hardKill(p.cmd)
		err := <-waitErr
		p.finish(err, reason)
	}
}

func (p *Process) finish(err error, reason model.TermReason) {
	defer runCleanup(p.opts.Cleanup)
	if p.drainTerminal != nil {
		p.drainTerminal()
	}

	outcome := &Outcome{
		Reason:          reason,
		Duration:        time.Since(p.started),
		PID:             p.PID(),
		TreeKilled:      treeKill || p.opts.TreeContained,
		Stdout:          p.stdout.Bytes(),
		Stderr:          p.stderr.Bytes(),
		TruncatedStdout: p.stdout.Dropped(),
		TruncatedStderr: p.stderr.Dropped(),
	}

	state := p.cmd.ProcessState
	switch {
	case err == nil:
		outcome.ExitCode = 0
		if reason == model.TermExited {
			outcome.Reason = model.TermExited
		}
	case errors.Is(err, exec.ErrWaitDelay):
		// The process exited but a descendant kept the pipes open. The exit
		// status is still valid.
		outcome.ExitCode = exitCode(state)
		if reason == model.TermExited {
			outcome.Reason = model.TermExited
		}
	default:
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			outcome.ExitCode = exitErr.ExitCode()
			if sig := signalFrom(state); sig != 0 {
				outcome.Signal = sig
				if reason == model.TermExited {
					outcome.Reason = model.TermSignaled
				}
			}
		} else {
			outcome.ExitCode = -1
			if reason == model.TermExited {
				outcome.Reason = model.TermLaunchFailed
				outcome.LaunchError = err.Error()
			}
		}
	}

	p.mu.Lock()
	p.outcome = outcome
	p.mu.Unlock()
}

func cancel(p *Process) {
	if p.cancel != nil {
		p.cancel()
	}
}

func exitCode(state *os.ProcessState) int {
	if state == nil {
		return -1
	}
	return state.ExitCode()
}

func runCleanup(cleanup []func()) {
	for _, fn := range cleanup {
		if fn != nil {
			fn()
		}
	}
}

func tee(buffer *limitedBuffer, sink io.Writer) io.Writer {
	if sink == nil {
		return buffer
	}
	return io.MultiWriter(buffer, sink)
}
