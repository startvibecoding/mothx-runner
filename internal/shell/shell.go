// Package shell resolves which shell runs a command and how it is invoked.
//
// The candidate chains, dialect table and argument construction live here so
// that neither the sandbox backends nor the executor need to know shell
// dialects. Resolution never rewrites a command: it picks a host, builds the
// right arguments and reports what it actually used.
package shell

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/startvibecoding/mothx-runner/internal/model"
)

// ScriptSpec describes a temporary script that must be materialised before
// the shell can run the command. It is used for cmd.exe, whose argument
// parsing cannot be trusted with arbitrary command text.
type ScriptSpec struct {
	Body   string
	Ext    string
	Prefix []string
	Suffix []string
}

// Resolved is a shell that passed validation and probing.
type Resolved struct {
	Path    string
	Family  string
	Profile model.ShellProfile
	// Args are the arguments after the shell path when no script is needed.
	Args []string
	// Script is set when the executor must materialise a temporary script.
	Script *ScriptSpec
}

// Argv returns the full argv for the resolved shell. scriptPath is only used
// when Script is set.
func (r *Resolved) Argv(scriptPath string) []string {
	argv := []string{r.Path}
	if r.Script == nil {
		return append(argv, r.Args...)
	}
	argv = append(argv, r.Script.Prefix...)
	argv = append(argv, scriptPath)
	return append(argv, r.Script.Suffix...)
}

// Options configures a Resolver. The function fields exist so that the
// candidate chains stay pure and unit-testable.
type Options struct {
	GOOS         string
	Env          func(string) string
	LookPath     func(string) (string, error)
	BusyboxPath  string
	ProbeTimeout time.Duration
	// Probe overrides the functional probe. It receives the shell path and
	// the probe arguments and must return an error when the shell is unusable.
	Probe func(ctx context.Context, path string, args []string) error
}

// Resolver resolves shells and caches probe verdicts.
type Resolver struct {
	opts Options

	mu         sync.Mutex
	probeCache map[string]error
}

// NewResolver builds a resolver, filling in defaults.
func NewResolver(opts Options) *Resolver {
	if opts.GOOS == "" {
		opts.GOOS = runtime.GOOS
	}
	if opts.Env == nil {
		opts.Env = os.Getenv
	}
	if opts.LookPath == nil {
		opts.LookPath = exec.LookPath
	}
	if opts.ProbeTimeout <= 0 {
		opts.ProbeTimeout = 5 * time.Second
	}
	if opts.Probe == nil {
		opts.Probe = defaultProbe
	}
	return &Resolver{opts: opts, probeCache: make(map[string]error)}
}

// Resolve picks a shell.
//
// An explicit shell is never silently replaced: when it is unusable the call
// fails. An implicit chain falls back in order and reports every skip as a
// degradation.
func (r *Resolver) Resolve(ctx context.Context, explicit string, requirePOSIX bool) (*Resolved, []model.Degradation, error) {
	candidates := r.candidates(explicit)
	if requirePOSIX {
		candidates = filterPOSIX(candidates)
		if len(candidates) == 0 {
			return nil, nil, errors.New("no POSIX-capable shell is available")
		}
	}

	var degradations []model.Degradation
	var reasons []string

	for _, candidate := range candidates {
		path, err := r.resolvePath(candidate)
		if err != nil {
			reasons = append(reasons, fmt.Sprintf("%s: %v", candidate, err))
			degradations = append(degradations, skipDegradation(candidate, err))
			continue
		}
		if err := validate(path, r.opts.GOOS); err != nil {
			reasons = append(reasons, fmt.Sprintf("%s: %v", path, err))
			degradations = append(degradations, skipDegradation(candidate, err))
			continue
		}
		if err := r.probe(ctx, path); err != nil {
			reasons = append(reasons, fmt.Sprintf("%s: %v", path, err))
			degradations = append(degradations, skipDegradation(candidate, err))
			continue
		}
		return build(path), degradations, nil
	}

	if explicit != "" {
		return nil, degradations, fmt.Errorf("explicit shell %q is unusable: %s", explicit, strings.Join(reasons, "; "))
	}
	return nil, degradations, fmt.Errorf("no usable shell in the candidate chain: %s", strings.Join(reasons, "; "))
}

func skipDegradation(candidate string, err error) model.Degradation {
	return model.Degradation{
		Code:      "shell-fallback",
		Dimension: "shell",
		Reason:    "skipped shell candidate " + candidate + ": " + err.Error(),
		Severity:  model.SeverityInfo,
	}
}

// filterPOSIX keeps only the candidates whose shell family speaks POSIX.
func filterPOSIX(candidates []string) []string {
	out := candidates[:0]
	for _, candidate := range candidates {
		if Profile(candidate).POSIX {
			out = append(out, candidate)
		}
	}
	return out
}

// Candidates returns the ordered candidate chain for the host.
func (r *Resolver) Candidates() []string {
	return r.candidates("")
}

func (r *Resolver) candidates(explicit string) []string {
	if explicit != "" {
		return []string{explicit}
	}

	var chain []string
	if userShell := r.opts.Env("SHELL"); userShell != "" && KnownFamily(userShell) {
		chain = append(chain, userShell)
	}

	switch r.opts.GOOS {
	case "darwin":
		chain = append(chain, "/bin/zsh", "/bin/bash", "/bin/sh")
	case "linux":
		chain = append(chain, "/bin/bash", "/bin/sh")
	case "freebsd", "openbsd", "netbsd", "dragonfly":
		chain = append(chain, "/bin/sh", "/bin/csh", "/bin/tcsh", "/bin/ksh")
	case "windows":
		chain = append(chain, r.windowsCandidates()...)
	case "plan9":
		chain = append(chain, "/bin/rc")
	default:
		chain = append(chain, "/bin/sh")
	}
	return dedupeCandidates(chain)
}

// dedupeCandidates removes repeated entries, which happen when $SHELL already
// names a shell that the platform chain contains.
func dedupeCandidates(candidates []string) []string {
	seen := make(map[string]struct{}, len(candidates))
	out := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		if _, ok := seen[candidate]; ok {
			continue
		}
		seen[candidate] = struct{}{}
		out = append(out, candidate)
	}
	return out
}

func (r *Resolver) windowsCandidates() []string {
	programFiles := r.opts.Env("ProgramFiles")
	if programFiles == "" {
		programFiles = `C:\Program Files`
	}
	systemRoot := r.opts.Env("SystemRoot")
	if systemRoot == "" {
		systemRoot = `C:\Windows`
	}

	var chain []string
	chain = append(chain, filepath.Join(programFiles, "PowerShell", "7", "pwsh.exe"))
	chain = append(chain, "pwsh.exe") // PATH, including Store execution aliases
	chain = append(chain, filepath.Join(systemRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe"))
	chain = append(chain, "powershell.exe")
	if r.opts.BusyboxPath != "" {
		chain = append(chain, r.opts.BusyboxPath)
	}
	return append(chain, "cmd.exe")
}

func (r *Resolver) resolvePath(candidate string) (string, error) {
	if filepath.IsAbs(candidate) {
		return candidate, nil
	}
	path, err := r.opts.LookPath(candidate)
	if err != nil {
		return "", fmt.Errorf("not found in PATH: %w", err)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("absolute path: %w", err)
	}
	return abs, nil
}

func (r *Resolver) probe(ctx context.Context, path string) error {
	r.mu.Lock()
	verdict, ok := r.probeCache[path]
	r.mu.Unlock()
	if ok {
		return verdict
	}

	probeCtx, cancel := context.WithTimeout(ctx, r.opts.ProbeTimeout)
	defer cancel()
	err := r.opts.Probe(probeCtx, path, ProbeArgs(path))

	r.mu.Lock()
	r.probeCache[path] = err
	r.mu.Unlock()
	return err
}

// Inspection describes one candidate without selecting it. It is what doctor
// uses to report the whole chain.
type Inspection struct {
	Candidate string
	Path      string
	Family    string
	Profile   model.ShellProfile
	Err       error
}

// Inspect resolves, validates and probes a single candidate.
func (r *Resolver) Inspect(ctx context.Context, candidate string) Inspection {
	out := Inspection{Candidate: candidate, Family: Family(candidate), Profile: Profile(candidate)}

	path, err := r.resolvePath(candidate)
	if err != nil {
		out.Err = err
		return out
	}
	out.Path = path
	out.Family = Family(path)
	out.Profile = Profile(path)

	if err := validate(path, r.opts.GOOS); err != nil {
		out.Err = err
		return out
	}
	if err := r.probe(ctx, path); err != nil {
		out.Err = err
	}
	return out
}

// ResetProbeCache drops cached verdicts.
func (r *Resolver) ResetProbeCache() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.probeCache = make(map[string]error)
}

func validate(path, goos string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("stat: %w", err)
	}
	if info.IsDir() {
		return errors.New("path is a directory")
	}
	if goos != "windows" && info.Mode()&0o111 == 0 {
		return errors.New("not executable")
	}
	return nil
}

func defaultProbe(ctx context.Context, path string, args []string) error {
	cmd := exec.CommandContext(ctx, path, args...)
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("probe failed: %w", err)
	}
	if !strings.Contains(string(out), "ok") {
		return fmt.Errorf("probe produced unexpected output %q", string(out))
	}
	return nil
}

// Family returns the shell family of path, or "unknown".
func Family(path string) string {
	base := strings.ToLower(baseName(path))
	base = strings.TrimSuffix(base, ".exe")
	switch {
	case strings.HasPrefix(base, "busybox"):
		return "busybox"
	case base == "bash":
		return "bash"
	case base == "zsh":
		return "zsh"
	case base == "ksh", base == "ksh93", base == "mksh":
		return "ksh"
	case base == "ash", base == "dash":
		return base
	case base == "sh":
		return "sh"
	case base == "csh":
		return "csh"
	case base == "tcsh":
		return "tcsh"
	case base == "fish":
		return "fish"
	case base == "cmd":
		return "cmd"
	case base == "powershell", base == "pwsh":
		return "powershell"
	case base == "rc":
		return "rc"
	default:
		return "unknown"
	}
}

// baseName returns the last element of a path, splitting on both separators
// so that Windows paths are understood on every host.
func baseName(path string) string {
	if i := strings.LastIndexAny(path, `/\`); i >= 0 {
		return path[i+1:]
	}
	return path
}

// KnownFamily reports whether path names a shell family the runner knows how
// to drive. It gates $SHELL so that an arbitrary binary is never treated as
// a shell.
func KnownFamily(path string) bool {
	return Family(path) != "unknown"
}

// Profile returns the dialect capabilities of the shell at path.
func Profile(path string) model.ShellProfile {
	switch Family(path) {
	case "sh", "ash", "dash", "busybox":
		return model.ShellProfile{
			Family: Family(path), POSIX: true, StderrRedirect: true, HereDoc: true,
			Pipe: true, Glob: true, Chain: true, EnvSyntax: "$VAR",
			ExitCode: "exit-status", UTF8: true,
		}
	case "bash", "zsh", "ksh":
		return model.ShellProfile{
			Family: Family(path), POSIX: true, StderrRedirect: true, HereDoc: true,
			Pipe: true, Glob: true, JobControl: true, Chain: true, EnvSyntax: "$VAR",
			ExitCode: "exit-status", UTF8: true,
		}
	case "csh", "tcsh":
		return model.ShellProfile{
			Family: Family(path), Pipe: true, Glob: true, JobControl: true, HereDoc: true,
			Chain: true, EnvSyntax: "$var", ExitCode: "exit-status", UTF8: true,
		}
	case "fish":
		return model.ShellProfile{
			Family: "fish", StderrRedirect: true, Pipe: true, Glob: true, JobControl: true,
			Chain: true, EnvSyntax: "$VAR", ExitCode: "status", UTF8: true,
		}
	case "cmd":
		return model.ShellProfile{
			Family: "cmd", StderrRedirect: true, Pipe: true, Chain: true,
			EnvSyntax: "%VAR%", ExitCode: "errorlevel", CRLF: true, TempScriptUsage: true,
		}
	case "powershell":
		return model.ShellProfile{
			Family: "powershell", StderrRedirect: true, HereDoc: true, Pipe: true, Glob: true,
			JobControl: true, Chain: true, EnvSyntax: "$env:VAR", ExitCode: "LASTEXITCODE",
			UTF8: true, CRLF: true, NoProfile: true, EncodedCommand: true, ExplicitExit: true,
		}
	case "rc":
		return model.ShellProfile{
			Family: "rc", Pipe: true, Glob: true, EnvSyntax: "$var", ExitCode: "exit-status",
		}
	default:
		return model.ShellProfile{Family: "unknown", EnvSyntax: "unknown", ExitCode: "unknown"}
	}
}

// ProbeArgs returns the arguments of a minimal command used to check that the
// shell actually starts and reports an exit status.
func ProbeArgs(path string) []string {
	switch Family(path) {
	case "busybox":
		return []string{"sh", "-c", "echo ok"}
	case "cmd":
		return []string{"/d", "/s", "/c", "echo ok"}
	case "powershell":
		return []string{"-NoProfile", "-NonInteractive", "-Command", "Write-Output ok"}
	default:
		return []string{"-c", "echo ok"}
	}
}

func build(path string) *Resolved {
	family := Family(path)
	profile := Profile(path)
	resolved := &Resolved{Path: path, Family: family, Profile: profile}

	switch family {
	case "busybox":
		resolved.Args = []string{"sh", "-c"}
	case "cmd":
		// cmd.exe re-parses its arguments, so arbitrary command text is
		// written to a temporary script instead of being passed inline.
		resolved.Script = &ScriptSpec{Ext: ".cmd", Prefix: []string{"/d", "/s", "/c"}}
	case "powershell":
		resolved.Args = []string{"-NoProfile", "-NonInteractive", "-EncodedCommand"}
	default:
		resolved.Args = []string{"-c"}
	}
	return resolved
}

// Prepare fills in the command for a resolved shell.
//
// For shells driven with -c the command becomes the last argument. For
// PowerShell it is wrapped so that the process exit status is the command's
// exit status, and encoded to avoid a second round of quoting. For cmd.exe
// the command becomes the body of a temporary script.
func Prepare(resolved *Resolved, command string) error {
	if resolved == nil {
		return errors.New("nil shell")
	}
	switch resolved.Family {
	case "cmd":
		if resolved.Script == nil {
			return errors.New("cmd shell resolved without a script spec")
		}
		resolved.Script.Body = command
	case "powershell":
		encoded, err := EncodePowerShell(command)
		if err != nil {
			return err
		}
		resolved.Args = append(resolved.Args, encoded)
	default:
		resolved.Args = append(resolved.Args, command)
	}
	return nil
}
