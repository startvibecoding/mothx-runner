package runner

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/startvibecoding/mothx-runner/internal/attribution"
	"github.com/startvibecoding/mothx-runner/internal/audit"
	"github.com/startvibecoding/mothx-runner/internal/backend"
	"github.com/startvibecoding/mothx-runner/internal/capability"
	"github.com/startvibecoding/mothx-runner/internal/confine"
	"github.com/startvibecoding/mothx-runner/internal/env"
	"github.com/startvibecoding/mothx-runner/internal/exec"
	"github.com/startvibecoding/mothx-runner/internal/model"
	"github.com/startvibecoding/mothx-runner/internal/policy"
	"github.com/startvibecoding/mothx-runner/internal/shell"
	"github.com/startvibecoding/mothx-runner/internal/shim"
	"github.com/startvibecoding/mothx-runner/internal/task"
)

// Options configures a Runner.
type Options struct {
	// StateDir holds task contexts. Empty uses the user cache directory.
	StateDir string
	// GOOS overrides the detected operating system. It exists for tests.
	GOOS string
	// Env reads environment variables. Empty uses os.Getenv.
	Env func(string) string
	// ParentEnv is the environment commands inherit from. Empty uses
	// os.Environ().
	ParentEnv []string
	// BusyboxPath points at an embedded busybox for Windows POSIX fallback.
	BusyboxPath string
	// MaxOutput caps each captured stream. Zero uses the executor default.
	MaxOutput int64
	// GracePeriod separates the soft kill from the hard kill.
	GracePeriod time.Duration
	// WaitDelay bounds how long inherited pipes may delay process teardown.
	WaitDelay time.Duration
	// Approver decides escalation requests. Without it, RequestEscalation
	// fails instead of silently widening the boundary.
	Approver Approver
	// Auditor receives one record per executed command. Auditing is the
	// detective control for the dimensions the sandbox does not cover.
	Auditor Auditor
	// HelperPath points at the mothx-runner binary that implements the shim
	// used for resource limits. Empty looks it up in PATH.
	HelperPath string
}

// Runner confines and runs commands.
type Runner struct {
	opts   Options
	chain  *capability.Chain
	shells *shell.Resolver

	// chainOverride lets tests inject a backend chain.
	chainOverride []confine.Backend

	mu    sync.Mutex
	tasks map[string]*task.Task
	// sessions holds persistent shells for scope=session tasks.
	sessions map[string]*sessionShell
	// sessionStart serialises creation of those shells.
	sessionStart sync.Mutex
}

type auditorAdapter struct{ inner Auditor }

func (a auditorAdapter) Record(rec audit.Record) { a.inner.Record(rec) }

// New builds a Runner.
func New(opts Options) (*Runner, error) {
	if opts.Env == nil {
		opts.Env = os.Getenv
	}
	if opts.ParentEnv == nil {
		opts.ParentEnv = os.Environ()
	}
	if opts.GOOS == "" {
		opts.GOOS = env.HostGOOS()
	}
	if opts.StateDir == "" {
		dir, err := defaultStateDir()
		if err != nil {
			return nil, err
		}
		opts.StateDir = dir
	}
	if err := os.MkdirAll(filepath.Join(opts.StateDir, "tasks"), 0o700); err != nil {
		return nil, fmt.Errorf("create state directory: %w", err)
	}

	r := &Runner{
		opts:     opts,
		sessions: make(map[string]*sessionShell),
		shells: shell.NewResolver(shell.Options{
			GOOS:        opts.GOOS,
			Env:         opts.Env,
			BusyboxPath: opts.BusyboxPath,
		}),
		tasks: make(map[string]*task.Task),
	}
	r.setChain(backend.DefaultChain(backend.Config{HelperPath: opts.HelperPath})...)
	return r, nil
}

// setChain replaces the backend chain. It is unexported because the public
// API must not expose internal backend types; tests in this package use it.
func (r *Runner) setChain(backends ...confine.Backend) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.chainOverride = backends
	r.chain = capability.NewChain(backends...)
}

func defaultStateDir() (string, error) {
	if dir, err := os.UserCacheDir(); err == nil && dir != "" {
		return filepath.Join(dir, "mothx-runner"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "", fmt.Errorf("locate a state directory: %w", err)
	}
	return filepath.Join(home, ".cache", "mothx-runner"), nil
}

// StateDir returns the directory holding task contexts.
func (r *Runner) StateDir() string { return r.opts.StateDir }

// Task returns an existing task context or creates one from p.
//
// A task is what makes several commands behave like one working session:
// the scratch directory, the caches, the working directory and the
// environment overlay all persist across commands.
func (r *Runner) Task(id string, p Policy) (*Task, error) {
	if err := task.ValidateID(id); err != nil {
		return nil, err
	}

	requested, err := normalizeInput(policyInput(p))
	if err != nil {
		return nil, err
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if existing, ok := r.tasks[id]; ok {
		if err := checkSamePolicy(id, existing.PolicyInput(), requested); err != nil {
			return nil, err
		}
		return r.attach(existing), nil
	}

	handle, err := task.Open(r.opts.StateDir, id)
	if err != nil {
		return nil, err
	}
	exists, err := task.Exists(r.opts.StateDir, id)
	if err != nil {
		return nil, err
	}
	if exists {
		// The task already has a boundary. Reusing the id with a different
		// policy would silently replace it, so the mismatch is an error.
		if err := checkSamePolicy(id, handle.PolicyInput(), requested); err != nil {
			return nil, err
		}
	} else {
		if _, err := handle.Init(policyInput(p)); err != nil {
			return nil, err
		}
	}
	r.tasks[id] = handle
	return r.attach(handle), nil
}

func (r *Runner) attach(handle *task.Task) *Task {
	return &Task{runner: r, handle: handle}
}

// RunOnce runs a single command in a throwaway task context and removes it
// afterwards.
func (r *Runner) RunOnce(ctx context.Context, p Policy, req Request) (*Result, error) {
	if p.Scope == ScopeSession {
		return nil, errors.New("session scope needs a Task; RunOnce would close the shell immediately")
	}
	id, err := randomID("once")
	if err != nil {
		return nil, err
	}
	t, err := r.Task(id, p)
	if err != nil {
		return nil, err
	}
	defer func() { _ = t.Close(true) }()
	return t.Run(ctx, req)
}

// DeleteTask removes a task and its scratch space. It is how a caller starts
// over when the policy must change (a policy mismatch is an error, not a
// silent reconfiguration).
func (r *Runner) DeleteTask(id string) error {
	r.mu.Lock()
	if handle, ok := r.tasks[id]; ok && handle.ActiveCommands() > 0 {
		r.mu.Unlock()
		return task.ErrBusy
	}
	delete(r.tasks, id)
	r.mu.Unlock()
	r.closeSession(id)

	handle, err := task.Open(r.opts.StateDir, id)
	if err != nil {
		return err
	}
	exists, err := task.Exists(r.opts.StateDir, id)
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	return handle.Close(true)
}

// Task is a task context bound to a Runner.
type Task struct {
	runner *Runner
	handle *task.Task
}

// ID returns the task identifier.
func (t *Task) ID() string { return t.handle.ID() }

// Scratch returns the task scratch directory.
func (t *Task) Scratch() string { return t.handle.Scratch() }

// Mode returns the current sandbox mode.
func (t *Task) Mode() Mode { return t.handle.Mode() }

// SetMode switches the sandbox mode. It never undoes what earlier commands
// wrote.
func (t *Task) SetMode(mode Mode) error {
	if err := t.handle.SetMode(mode); err != nil {
		return err
	}
	t.runner.closeSession(t.handle.ID())
	return nil
}

// SetCwd updates the task working directory.
func (t *Task) SetCwd(cwd string) error {
	if err := t.handle.SetCwd(cwd); err != nil {
		return err
	}
	t.runner.closeSession(t.handle.ID())
	return nil
}

// SetEnv updates the task environment overlay.
func (t *Task) SetEnv(values map[string]string) error {
	if err := t.handle.SetEnv(values); err != nil {
		return err
	}
	t.runner.closeSession(t.handle.ID())
	return nil
}

// Close releases the task. With remove set, the task directory and its
// scratch space are deleted; a task with running commands refuses removal.
func (t *Task) Close(remove bool) error {
	if err := t.handle.Close(remove); err != nil {
		return err
	}
	t.runner.closeSession(t.handle.ID())
	t.runner.mu.Lock()
	delete(t.runner.tasks, t.handle.ID())
	t.runner.mu.Unlock()
	return nil
}

// ActiveCommands reports how many commands are running in this task.
func (t *Task) ActiveCommands() int { return t.handle.ActiveCommands() }

// Run executes one command and waits for it.
func (t *Task) Run(ctx context.Context, req Request) (*Result, error) {
	return t.run(ctx, req, nil)
}

// Start executes one command in the background.
func (t *Task) Start(ctx context.Context, req Request) (*Job, error) {
	return t.start(ctx, req, nil)
}

// run executes one command, optionally with a mode override that applies to
// this command only.
func (t *Task) run(ctx context.Context, req Request, override *Mode) (*Result, error) {
	if t.handle.Scope() == model.ScopeSession {
		return t.runSession(ctx, req, override)
	}
	job, err := t.start(ctx, req, override)
	if err != nil {
		return nil, err
	}
	return job.Wait(), nil
}

func (t *Task) start(ctx context.Context, req Request, override *Mode) (*Job, error) {
	return t.startWithTerminal(ctx, req, override, nil)
}

func (t *Task) startWithTerminal(ctx context.Context, req Request, override *Mode, terminal *exec.Terminal) (*Job, error) {
	scope := t.handle.Scope()
	if scope == model.ScopeSession {
		return nil, errors.New("session scope does not support background or escalated commands; use scope=command for those")
	}
	if scope != "" && !slices.Contains(SDKJobCapabilities().Scopes, scope) {
		return nil, fmt.Errorf("unsupported job scope %q", scope)
	}
	// A command whose escalation was rejected stays denied: re-running it
	// without a grant is refused instead of quietly succeeding another way.
	if override == nil && req.Command != "" && t.handle.IsCommandDenied(req.Command) {
		return nil, fmt.Errorf("%w: %s", ErrCommandDenied, req.Command)
	}

	// Concurrent commands get a private TMPDIR so that they cannot collide on
	// lock files and cache writes, while the shared scratch stays bound at
	// /tmp for continuity.
	concurrent := t.handle.BeginCommand()

	prepared, err := t.runner.prepare(ctx, t.handle, req, override, concurrent)
	if err != nil {
		t.handle.EndCommand()
		t.runner.recordLaunchFailure(t.handle, req, err)
		return nil, err
	}

	treeContained := prepared.confined.Shim != nil &&
		(prepared.confined.Shim.Windows != nil ||
			(t.runner.opts.GOOS == "windows" && len(prepared.confined.Shim.RLimits) > 0))
	// Attribution is a side channel: failing to start it must never block the
	// command. Only Seatbelt has kernel deny events to correlate.
	var monitor *attribution.Monitor
	if t.runner.opts.GOOS == "darwin" && prepared.confined.Backend == "sandbox-exec" {
		if m, startErr := attribution.Start(attribution.Options{Tag: prepared.tag}); startErr == nil {
			monitor = m
		}
	}

	proc, err := exec.Start(ctx, exec.Options{
		Argv:        prepared.argv,
		Env:         prepared.env,
		Dir:         prepared.dir,
		Stdin:       req.Stdin,
		Terminal:    terminal,
		Stdout:      req.Stdout,
		Stderr:      req.Stderr,
		MaxOutput:   t.runner.opts.MaxOutput,
		Timeout:     req.Limits.Timeout,
		GracePeriod: t.runner.opts.GracePeriod,
		WaitDelay:   t.runner.opts.WaitDelay,
		Cleanup:     prepared.cleanup,
		// A Windows Job Object contains the tree even though the executor's
		// Unix-style group kill is unavailable.
		TreeContained: treeContained,
	})
	if err != nil {
		if monitor != nil {
			monitor.Stop()
		}
		prepared.runCleanup()
		t.handle.EndCommand()
		t.runner.recordLaunchFailure(t.handle, req, err)
		return nil, fmt.Errorf("start command: %w", err)
	}
	if monitor != nil {
		monitor.SetRootPID(proc.PID())
	}

	job := &Job{proc: proc, done: make(chan struct{})}
	go func() {
		defer close(job.done)
		outcome := proc.Wait()
		report := attribution.Report{Status: attribution.StatusUnavailable}
		if monitor != nil {
			report = monitor.Stop()
		}
		job.result = prepared.result(outcome, t.handle.ID(), report)
		if monitor != nil && job.result.Denied && len(job.result.Violations) == 0 {
			job.result.Violations = monitor.Recover(prepared.sensitivePaths())
		}
		t.handle.EndCommand()
	}()
	return job, nil
}

// Job is a command running in the background.
type Job struct {
	proc   *exec.Process
	done   chan struct{}
	result *Result
}

// PID returns the process id.
func (j *Job) PID() int { return j.proc.PID() }

// Done is closed when the command has stopped.
func (j *Job) Done() <-chan struct{} { return j.done }

// Wait blocks until the command has stopped and returns its result.
func (j *Job) Wait() *Result {
	<-j.done
	return j.result
}

// Kill terminates the command and its descendants.
func (j *Job) Kill() { j.proc.Kill() }

type prepared struct {
	ir           *policy.IR
	deny         []policy.DenyEntry
	confined     *confine.ConfinedArgv
	argv         []string
	env          []string
	dir          string
	shellPath    string
	shellProfile model.ShellProfile
	degradations []model.Degradation
	cleanup      []func()

	// requestCommand and requestArgv describe what the caller asked for,
	// before the backend wrapped it. They are what the audit record shows.
	requestCommand string
	requestArgv    []string
	auditor        audit.Auditor
	appliedLimits  []string
	tag            string
}

func (p *prepared) runCleanup() {
	for _, fn := range p.cleanup {
		if fn != nil {
			fn()
		}
	}
}

// sensitivePaths are the paths whose denial is unambiguous for this command:
// credential masks and files the policy already protects. They let attribution
// recover events from children that exited before their ancestry was checked.
func (p *prepared) sensitivePaths() []string {
	paths := append([]string{}, p.ir.CredentialMask...)
	for _, entry := range p.deny {
		switch entry.Disposition {
		case policy.DispMask, policy.DispReadOnly, policy.DispDenyExec:
			paths = append(paths, entry.Path)
		}
	}
	return dedupeStrings(paths)
}

func (p *prepared) result(outcome *exec.Outcome, taskID string, report attribution.Report) *Result {
	res := &Result{
		ExitCode:        outcome.ExitCode,
		Signal:          outcome.Signal,
		Reason:          outcome.Reason,
		Stdout:          outcome.Stdout,
		Stderr:          outcome.Stderr,
		TruncatedStdout: outcome.TruncatedStdout,
		TruncatedStderr: outcome.TruncatedStderr,
		Duration:        outcome.Duration,
		Backend:         p.confined.Backend,
		Mode:            p.ir.Mode,
		Scope:           p.ir.Scope,
		Profile:         p.ir.Profile,
		Enforcement:     p.confined.Enforcement,
		EnforcementGaps: p.confined.Gaps,
		Shell:           p.shellPath,
		ShellProfile:    p.shellProfile,
		WritableRoots:   policy.AllWritable(p.ir),
		TreeKilled:      outcome.TreeKilled,
		AppliedLimits:   p.appliedLimits,
		Degradations:    p.degradations,
		Network:         NetworkNotIsolated,
		TaskID:          taskID,
		LaunchError:     outcome.LaunchError,
		Attribution:     string(report.Status),
		Violations:      report.Violations,
	}
	for _, entry := range p.deny {
		res.DeniedPaths = append(res.DeniedPaths, entry.Path)
	}

	res.Denied = matchesSignatures(p.confined.DenialSignatures, outcome)
	if res.Denied {
		res.DenialMarker = denialMarker(p.ir.Mode)
	}
	res.LauncherFailed = outcome.Reason == model.TermLaunchFailed ||
		matchesFailureRules(p.confined.RunnerFailureRules, outcome)

	p.record(res, outcome)
	return res
}

// record writes the audit record, if an auditor is configured. Auditing must
// never break the command path, so a failing auditor is ignored.
func (p *prepared) record(res *Result, outcome *exec.Outcome) {
	if p.auditor == nil {
		return
	}
	p.auditor.Record(audit.Record{
		Time:            time.Now().UTC(),
		TaskID:          res.TaskID,
		Command:         p.requestCommand,
		Argv:            p.requestArgv,
		Backend:         res.Backend,
		Mode:            res.Mode,
		Scope:           res.Scope,
		Profile:         res.Profile,
		Enforcement:     res.Enforcement,
		EnforcementGaps: res.EnforcementGaps,
		Shell:           res.Shell,
		WritableRoots:   res.WritableRoots,
		DeniedPaths:     res.DeniedPaths,
		EnvKeys:         audit.EnvKeys(p.env),
		ExitCode:        res.ExitCode,
		Signal:          res.Signal,
		Reason:          res.Reason,
		DurationMs:      outcome.Duration.Milliseconds(),
		TruncatedStdout: res.TruncatedStdout,
		TruncatedStderr: res.TruncatedStderr,
		Denied:          res.Denied,
		LauncherFailed:  res.LauncherFailed,
		TreeKilled:      res.TreeKilled,
		AppliedLimits:   res.AppliedLimits,
		Degradations:    res.Degradations,
		Network:         res.Network,
		LaunchError:     res.LaunchError,
	})
}

func (r *Runner) prepare(ctx context.Context, handle *task.Task, req Request, override *Mode, concurrent bool) (*prepared, error) {
	// The policy is re-normalised per command: paths can appear, disappear or
	// be swapped for a symlink while a task runs.
	input := handle.PolicyInput()
	if override != nil {
		// A grant widens this command only; the task keeps its own mode.
		input.Mode = *override
		input.FailMode = policy.DefaultFailMode(*override)
	}
	ir, err := policy.Normalize(input)
	if err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	r.addPlatformTemp(ir)

	deny, denyDegradations := policy.ForcedDeny(ir)

	var selection *capability.Selection
	if ir.Mode == model.ModeNone {
		// Mode none explicitly means "run without a sandbox"; the fail mode
		// does not apply and no backend must be asked to enforce anything.
		selection, err = r.chain.NoSandbox()
	} else {
		need := capability.Need{
			WriteScope:  true,
			DenyEntries: true,
			DenyExec:    hasDenyExec(deny),
			DenyDefault: ir.Profile == model.ProfileDenyDefault,
		}
		selection, err = r.chain.Select(ctx, need, ir.FailMode)
	}
	if err != nil {
		return nil, err
	}
	if ir.Profile == model.ProfileDenyDefault && !selection.Backend.Caps().DenyDefault {
		return nil, fmt.Errorf("backend %s cannot enforce profile %q", selection.Backend.Name(), ir.Profile)
	}

	p := &prepared{
		ir:           ir,
		deny:         deny,
		degradations: append(append([]model.Degradation{}, denyDegradations...), selection.Degradations...),
	}

	dir := ir.TaskCwd
	if req.WorkDir != "" {
		canonical, err := policy.Canonical(req.WorkDir)
		if err != nil {
			return nil, fmt.Errorf("work directory: %w", err)
		}
		if ir.Mode != model.ModeNone && !insideAny(canonical, append(append([]string{}, ir.WorkspaceRoots...), ir.ExtraWritable...)) {
			return nil, fmt.Errorf("work directory %q is outside every workspace root and extra writable path", req.WorkDir)
		}
		dir = canonical
	}
	p.dir = dir
	ir.TaskCwd = dir

	p.requestCommand = req.Command
	p.requestArgv = append([]string{}, req.Argv...)
	if r.opts.Auditor != nil {
		p.auditor = auditorAdapter{r.opts.Auditor}
	}

	if len(req.Argv) > 0 {
		p.argv = append([]string{}, req.Argv...)
	} else {
		if req.Command == "" {
			return nil, errors.New("request has neither a command nor an argv")
		}
		resolved, shellDegradations, err := r.shells.Resolve(ctx, req.Shell, req.RequirePOSIX)
		if err != nil {
			return nil, err
		}
		p.degradations = append(p.degradations, shellDegradations...)
		p.shellPath = resolved.Path
		p.shellProfile = resolved.Profile

		if err := shell.Prepare(resolved, req.Command); err != nil {
			return nil, err
		}
		if resolved.Script != nil {
			scriptPath, cleanup, err := writeScript(ir.ScratchDir, resolved.Script)
			if err != nil {
				return nil, err
			}
			p.cleanup = append(p.cleanup, cleanup)
			p.argv = resolved.Argv(scriptPath)
		} else {
			p.argv = resolved.Argv("")
		}
	}

	// The attribution tag doubles as the name of the per-command temporary
	// directory, so it must exist before the environment and the request are
	// built.
	tag, err := randomID("cmd")
	if err != nil {
		p.runCleanup()
		return nil, err
	}
	p.tag = tag

	// TMPDIR always points inside the sandbox: the host TMPDIR may name a
	// path that is read-only there, and temporary files must survive across
	// commands in the same task. Concurrent commands get a private subdirectory.
	// Only bwrap mounts the scratch directory at /tmp; backends without a
	// mount namespace (Seatbelt, landlock, none) name the host scratch path
	// directly instead.
	tmpPath, err := taskTempPath(r.opts.GOOS, selection.Backend.Name(), ir.ScratchDir, tag, concurrent)
	if err != nil {
		p.runCleanup()
		return nil, err
	}
	envOverlay := map[string]string{"TMPDIR": tmpPath, "TEMP": tmpPath, "TMP": tmpPath}
	if selection.Backend.Name() != "none" && len(ir.CacheDirs) > 0 {
		env.SetCacheDefaults(envOverlay, ir.CacheDirs[0])
	}

	p.env = env.Build(env.Mode(ir.EnvMode), r.opts.GOOS, r.opts.ParentEnv, ir.EnvAllow, envOverlay, ir.Env, req.Env)
	if len(ir.CredentialMaskEnv) > 0 {
		p.env = env.DropKeys(p.env, ir.CredentialMaskEnv)
	}

	confined, err := selection.Backend.Confine(ctx, confine.Request{
		IR:   ir,
		Deny: deny,
		Argv: p.argv,
		Env:  p.env,
		Dir:  p.dir,
		Tag:  tag,
	})
	if err != nil {
		p.runCleanup()
		return nil, fmt.Errorf("confine: %w", err)
	}
	p.confined = confined
	p.argv = confined.Argv
	p.cleanup = append(p.cleanup, confined.Cleanup...)
	p.degradations = append(p.degradations, confined.Degradations...)

	if err := r.applyShim(p, req.Limits); err != nil {
		p.runCleanup()
		return nil, err
	}
	if len(selection.Gaps) > 0 {
		p.confined.Gaps = appendUnique(p.confined.Gaps, selection.Gaps...)
		if p.confined.Enforcement == model.EnforcementFull {
			p.confined.Enforcement = model.EnforcementPartial
		}
	}
	return p, nil
}

// maxShimSpecBytes bounds the JSON spec passed through the environment
// variable. The design prefers anonymous files for large payloads; until that
// exists, an oversized spec fails closed instead of being truncated.
const maxShimSpecBytes = 24 << 10

// applyShim wraps the confined argv with the shim when the backend asked for
// process restrictions (landlock) or the request asks for resource limits.
//
// The shim runs outside the sandbox and applies the restrictions before
// exec'ing the launcher, so they cover the whole tree and the runner itself
// is never limited. Backend-provided restrictions are mandatory: running the
// command without them would silently drop the boundary the backend was
// selected for.
// addPlatformTemp keeps macOS tools that ignore TMPDIR working.
//
// The Darwin C library exposes a per-user temporary directory through
// confstr(_CS_DARWIN_USER_TEMP_DIR); mktemp, xcrun and some build tools use it
// instead of $TMPDIR. Under a write-denying profile that path is outside the
// declared roots, so those tools fail with EPERM. The directory is derived
// infrastructure (like the task cache), not part of the policy identity, and
// it is visible in the result's writableRoots.
func (r *Runner) addPlatformTemp(ir *policy.IR) {
	if r.opts.GOOS != "darwin" {
		return
	}
	tmp := r.opts.Env("TMPDIR")
	if tmp == "" {
		return
	}
	canonical, err := policy.Canonical(tmp)
	if err != nil {
		return
	}
	info, err := os.Stat(canonical)
	if err != nil || !info.IsDir() {
		return
	}
	ir.CacheDirs = append(ir.CacheDirs, canonical)
}

func (r *Runner) applyShim(p *prepared, limits Limits) error {
	spec := shim.Spec{}
	mandatory := p.confined.Shim != nil
	if mandatory {
		spec = *p.confined.Shim
	}
	rlimits, applied := shimSpec(limits)
	spec.RLimits = append(spec.RLimits, rlimits.RLimits...)
	if spec.Empty() {
		return nil
	}

	helper, err := shim.ResolveHelper(r.opts.HelperPath)
	if err != nil {
		if mandatory {
			return fmt.Errorf("this backend needs the shim helper: %w", err)
		}
		p.degradations = append(p.degradations, model.Degradation{
			Code:      "resource-limits-unavailable",
			Dimension: "rlimit",
			Reason:    "resource limits were requested but no shim helper is available: " + err.Error(),
			Severity:  model.SeverityWarn,
		})
		return nil
	}

	encoded, err := spec.Encode()
	if err != nil {
		return fmt.Errorf("shim spec: %w", err)
	}
	if len(encoded) > maxShimSpecBytes {
		return fmt.Errorf("shim spec is %d bytes, over the %d-byte limit; the deny set is too large to pass through the environment", len(encoded), maxShimSpecBytes)
	}
	wrapped, err := shim.Wrap(helper, spec, p.argv)
	if err != nil {
		return fmt.Errorf("shim wrap: %w", err)
	}

	p.argv = wrapped
	p.env = append(p.env, shim.SpecEnv+"="+encoded)
	p.appliedLimits = applied
	return nil
}

// recordLaunchFailure writes an audit record for a command that never
// started. Launch failures are exactly the events an operator needs to see,
// so they must not be silent just because there is no command output.
func (r *Runner) recordLaunchFailure(handle *task.Task, req Request, cause error) {
	if r.opts.Auditor == nil {
		return
	}
	r.opts.Auditor.Record(AuditRecord{
		Time:           time.Now().UTC(),
		TaskID:         handle.ID(),
		Command:        req.Command,
		Argv:           append([]string{}, req.Argv...),
		Mode:           handle.Mode(),
		Reason:         model.TermLaunchFailed,
		LauncherFailed: true,
		LaunchError:    cause.Error(),
		Network:        NetworkNotIsolated,
	})
}

func hasDenyExec(deny []policy.DenyEntry) bool {
	for _, entry := range deny {
		if entry.Disposition == policy.DispDenyExec {
			return true
		}
	}
	return false
}

func insideAny(path string, parents []string) bool {
	for _, parent := range parents {
		if policy.Contains(parent, path) {
			return true
		}
	}
	return false
}

// taskTempPath returns the path TMPDIR/TEMP/TMP should name inside the sandbox.
//
// Only bwrap mounts the task scratch at /tmp, so its environment points at the
// mount. Backends without a mount namespace (Windows, Seatbelt, landlock, none)
// keep host paths and name the scratch directory directly; pointing TMPDIR at a
// fixed /tmp there would be a path the sandbox does not allow.
func taskTempPath(goos, backend, scratchDir, tag string, concurrent bool) (string, error) {
	mountsScratch := goos != "windows" && backend == "bwrap"
	mount := scratchMount
	if !mountsScratch {
		if scratchDir == "" {
			return "", errors.New("this task needs a scratch directory for TMPDIR")
		}
		mount = scratchDir
	}
	if !concurrent {
		return mount, nil
	}
	sub := filepath.Join(scratchDir, "cmd-"+tag)
	if err := os.MkdirAll(sub, 0o700); err != nil {
		return "", fmt.Errorf("create per-command temporary directory: %w", err)
	}
	if !mountsScratch {
		return sub, nil
	}
	return filepath.Join(mount, "cmd-"+tag), nil
}

func appendUnique(list []string, values ...string) []string {
	for _, value := range values {
		found := false
		for _, item := range list {
			if item == value {
				found = true
				break
			}
		}
		if !found {
			list = append(list, value)
		}
	}
	return list
}

// writeScript materialises a temporary script for shells that cannot be
// trusted with inline command text.
func writeScript(dir string, spec *shell.ScriptSpec) (string, func(), error) {
	if dir == "" {
		dir = os.TempDir()
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", nil, fmt.Errorf("create script directory: %w", err)
	}
	name, err := randomID("script")
	if err != nil {
		return "", nil, err
	}
	path := filepath.Join(dir, name+spec.Ext)

	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", nil, fmt.Errorf("create script: %w", err)
	}
	if _, err := io.WriteString(file, spec.Body); err != nil {
		file.Close()
		os.Remove(path)
		return "", nil, fmt.Errorf("write script: %w", err)
	}
	if err := file.Close(); err != nil {
		os.Remove(path)
		return "", nil, fmt.Errorf("close script: %w", err)
	}

	var once sync.Once
	cleanup := func() {
		once.Do(func() { _ = os.Remove(path) })
	}
	return path, cleanup, nil
}

func randomID(prefix string) (string, error) {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate id: %w", err)
	}
	return prefix + "-" + hex.EncodeToString(buf), nil
}

func matchesSignatures(signatures []model.Signature, outcome *exec.Outcome) bool {
	for _, sig := range signatures {
		if sig.ExitCode != nil && *sig.ExitCode != outcome.ExitCode {
			continue
		}
		if matchesOutput(sig.Match, sig.Regex, sig.Stream, outcome) {
			return true
		}
	}
	return false
}

func matchesFailureRules(rules []model.FailureRule, outcome *exec.Outcome) bool {
	for _, rule := range rules {
		if rule.ExitCode != nil && *rule.ExitCode != outcome.ExitCode {
			continue
		}
		if matchesOutput(rule.Match, rule.Regex, "", outcome) {
			return true
		}
	}
	return false
}

func matchesOutput(match string, isRegex bool, stream string, outcome *exec.Outcome) bool {
	if match == "" {
		return false
	}
	candidates := make([][]byte, 0, 2)
	switch stream {
	case "stdout":
		candidates = append(candidates, outcome.Stdout)
	case "stderr":
		candidates = append(candidates, outcome.Stderr)
	default:
		candidates = append(candidates, outcome.Stdout, outcome.Stderr)
	}

	for _, candidate := range candidates {
		if isRegex {
			re, err := regexp.Compile(match)
			if err != nil {
				continue
			}
			if re.Match(candidate) {
				return true
			}
			continue
		}
		// errno spellings are localised and dialects differ in case: zsh prints
		// "operation not permitted" where bash prints "Operation not permitted".
		// Signatures are therefore matched case-insensitively.
		if strings.Contains(strings.ToLower(string(candidate)), strings.ToLower(match)) {
			return true
		}
	}
	return false
}

func policyInput(p Policy) policy.Input {
	return policy.Input{
		WorkspaceRoots:    append([]string{}, p.WorkspaceRoots...),
		ExtraWritable:     append([]string{}, p.ExtraWritable...),
		Deny:              append([]string{}, p.Deny...),
		Mode:              p.Mode,
		FailMode:          p.FailMode,
		Scope:             p.Scope,
		Profile:           p.Profile,
		ProtectGit:        p.ProtectGit,
		AllowSymlinkRoots: append([]string{}, p.AllowSymlinkRoots...),
		EnvMode:           p.EnvMode,
		EnvAllow:          append([]string{}, p.EnvAllow...),
		CredentialMask:    append([]string{}, p.CredentialMask...),
		CredentialMaskEnv: append([]string{}, p.CredentialMaskEnv...),
		VirtualCommands:   p.VirtualCommands,
	}
}

func dedupeStrings(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	out := values[:0]
	for _, value := range values {
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	return out
}
