// Package runner is the public SDK of mothx-runner: it confines a command to
// a declared blast radius and runs it.
//
// A Go agent (mothx) embeds this package; other agents use the CLI, which is
// a JSON shell around the same API. Both share one implementation, so the
// semantics cannot drift.
package runner

import (
	"io"
	"time"

	"github.com/startvibecoding/mothx-runner/internal/audit"
	"github.com/startvibecoding/mothx-runner/internal/model"
)

// Mode, FailMode, Enforcement, TermReason, Severity, Degradation, Violation,
// ShellProfile, Signature and FailureRule are re-exported so that callers
// never import an internal package.
type (
	Mode         = model.Mode
	FailMode     = model.FailMode
	Enforcement  = model.Enforcement
	TermReason   = model.TermReason
	Severity     = model.Severity
	Degradation  = model.Degradation
	Violation    = model.Violation
	ShellProfile = model.ShellProfile
	Signature    = model.Signature
	FailureRule  = model.FailureRule
)

// Sandbox modes.
const (
	ModeStrict   = model.ModeStrict
	ModeStandard = model.ModeStandard
	ModeNone     = model.ModeNone
)

// Scope selects what the sandbox wraps.
type Scope = model.Scope

// Sandbox scopes.
const (
	ScopeCommand = model.ScopeCommand
	ScopeSession = model.ScopeSession
	ScopeProcess = model.ScopeProcess
)

// Profile selects the sandbox profile. The zero value means the default
// write-scope profile.
type Profile = model.Profile

// Sandbox profiles.
const (
	ProfileWriteScope  = model.ProfileWriteScope
	ProfileDenyDefault = model.ProfileDenyDefault
)

// Fail modes.
const (
	FailRequire = model.FailRequire
	FailPrefer  = model.FailPrefer
	FailNone    = model.FailNone
)

// Enforcement levels.
const (
	EnforcementFull    = model.EnforcementFull
	EnforcementPartial = model.EnforcementPartial
	EnforcementNone    = model.EnforcementNone
)

// Termination reasons.
const (
	TermExited        = model.TermExited
	TermSignaled      = model.TermSignaled
	TermTimeout       = model.TermTimeout
	TermCanceled      = model.TermCanceled
	TermLaunchFailed  = model.TermLaunchFailed
	TermLimitExceeded = model.TermLimitExceeded
)

// NetworkNotIsolated is the fixed value reported in Result.Network: network
// isolation is deliberately not implemented, and every result says so.
const NetworkNotIsolated = model.NetworkNotIsolated

// AuditRecord is one command's audit record. It is the public alias of the
// internal record so SDK callers never import internal packages.
type AuditRecord = audit.Record

// Auditor receives one record per command (including launch failures).
type Auditor interface {
	Record(rec AuditRecord)
}

// AuditorFunc adapts a function to Auditor.
type AuditorFunc func(rec AuditRecord)

// Record implements Auditor.
func (f AuditorFunc) Record(rec AuditRecord) { f(rec) }

// Policy is the blast radius a command is allowed to have.
type Policy struct {
	// WorkspaceRoots are the task's working directories (1..N). The mode
	// decides whether they are writable.
	WorkspaceRoots []string `json:"workspaceRoots"`
	// ExtraWritable are writable paths unrelated to the workspace, such as
	// tool caches. They stay writable in every mode.
	ExtraWritable []string `json:"extraWritable,omitempty"`
	// Deny are caller-supplied denied paths. They must not overlap any
	// writable path.
	Deny []string `json:"deny,omitempty"`
	// Mode selects strict (roots read-only), standard (roots writable) or
	// none (no sandbox).
	Mode Mode `json:"mode"`
	// FailMode decides what happens when the policy cannot be enforced.
	// Empty derives the default from Mode.
	FailMode FailMode `json:"failMode,omitempty"`
	// Profile selects the sandbox profile. Empty means write-scope;
	// deny-default is the opt-in high-security macOS profile.
	Profile Profile `json:"profile,omitempty"`
	// Scope selects what the sandbox wraps: command (default), session or
	// process.
	Scope Scope `json:"scope,omitempty"`
	// ProtectGit makes the whole .git directory read-only instead of only
	// its governance files.
	ProtectGit bool `json:"protectGit,omitempty"`
	// AllowSymlinkRoots opts specific logical paths out of the symlinked
	// writable root rejection.
	AllowSymlinkRoots []string `json:"allowSymlinkRoots,omitempty"`
	// EnvMode selects how the child environment is built: "clean"
	// (default), "allowlist" or "inherit".
	EnvMode string `json:"envMode,omitempty"`
	// EnvAllow lists the variables kept in "allowlist" mode.
	EnvAllow []string `json:"envAllow,omitempty"`
	// CredentialMask opts specific paths into full masking (no read, no write).
	// Empty is the default: credential files stay readable and read-only.
	CredentialMask []string `json:"credentialMask,omitempty"`
	// CredentialMaskEnv drops the named variables from the child environment.
	CredentialMaskEnv []string `json:"credentialMaskEnv,omitempty"`
	// VirtualCommands enables the opt-in virtual read/write API.
	VirtualCommands bool `json:"virtualCommands,omitempty"`
}

// Limits bound one command.
type Limits struct {
	// Timeout bounds the wall clock. Zero means no deadline.
	Timeout time.Duration `json:"timeout,omitempty"`
	// MaxOutput caps each captured stream in bytes. Zero means the default.
	MaxOutput int64 `json:"maxOutput,omitempty"`

	// MaxProcs caps the number of processes for the real user (RLIMIT_NPROC).
	// It counts every process of that user, not only this command's tree.
	MaxProcs int `json:"maxProcs,omitempty"`
	// MaxOpenFiles caps open file descriptors (RLIMIT_NOFILE).
	MaxOpenFiles int `json:"maxOpenFiles,omitempty"`
	// MaxFileSize caps the size of a single written file in bytes
	// (RLIMIT_FSIZE).
	MaxFileSize int64 `json:"maxFileSize,omitempty"`
	// CPUTime caps CPU time (RLIMIT_CPU); it is rounded up to whole seconds.
	CPUTime time.Duration `json:"cpuTime,omitempty"`
	// MaxMemory caps the address space in bytes (RLIMIT_AS).
	MaxMemory int64 `json:"maxMemory,omitempty"`
}

// nonZero lists the process-wide resource limits the caller asked for.
// Timeout and MaxOutput are applied by the executor and are not part of this
// set.
func (l Limits) nonZero() []string {
	var set []string
	if l.MaxProcs > 0 {
		set = append(set, "maxProcs")
	}
	if l.MaxOpenFiles > 0 {
		set = append(set, "maxOpenFiles")
	}
	if l.MaxFileSize > 0 {
		set = append(set, "maxFileSize")
	}
	if l.CPUTime > 0 {
		set = append(set, "cpuTime")
	}
	if l.MaxMemory > 0 {
		set = append(set, "maxMemory")
	}
	return set
}

// Request is one command to run.
type Request struct {
	// Command is a shell command string. It is run by the resolved shell.
	Command string `json:"command,omitempty"`
	// Argv runs a program directly, without a shell. When set, Command and
	// Shell are ignored.
	Argv []string `json:"argv,omitempty"`
	// Shell pins the shell. An unusable explicit shell is an error: it is
	// never silently replaced.
	Shell string `json:"shell,omitempty"`
	// RequirePOSIX restricts the chain to POSIX-capable shells.
	RequirePOSIX bool `json:"requirePosix,omitempty"`
	// WorkDir overrides the task working directory for this command.
	WorkDir string `json:"workDir,omitempty"`
	// Env is an environment overlay applied on top of the task overlay.
	Env map[string]string `json:"env,omitempty"`
	// Limits bound this command.
	Limits Limits `json:"limits,omitempty"`

	// Stdin is the command's standard input. nil means an empty stdin.
	Stdin io.Reader `json:"-"`
	// Stdout and Stderr receive the streams in addition to the captured copy.
	Stdout io.Writer `json:"-"`
	Stderr io.Writer `json:"-"`
}

// Result is the outcome of one command.
type Result struct {
	ExitCode int        `json:"exitCode"`
	Signal   int        `json:"signal,omitempty"`
	Reason   TermReason `json:"reason"`

	Stdout          []byte `json:"stdout,omitempty"`
	Stderr          []byte `json:"stderr,omitempty"`
	TruncatedStdout int64  `json:"truncatedStdout,omitempty"`
	TruncatedStderr int64  `json:"truncatedStderr,omitempty"`

	Duration time.Duration `json:"duration"`

	Backend         string       `json:"backend"`
	Mode            Mode         `json:"mode"`
	Scope           Scope        `json:"scope,omitempty"`
	Profile         Profile      `json:"profile,omitempty"`
	Enforcement     Enforcement  `json:"enforcement"`
	EnforcementGaps []string     `json:"enforcementGaps,omitempty"`
	Shell           string       `json:"shell,omitempty"`
	ShellProfile    ShellProfile `json:"shellProfile,omitempty"`
	WritableRoots   []string     `json:"writableRoots,omitempty"`
	DeniedPaths     []string     `json:"deniedPaths,omitempty"`

	// Denied reports that the output matched a boundary-denial dialect.
	Denied bool `json:"denied,omitempty"`
	// DenialMarker is the single vocabulary a model sees when the boundary
	// refuses an operation, whatever mechanism refused it.
	DenialMarker string `json:"denialMarker,omitempty"`
	// LauncherFailed reports that the output matched a launcher-failure rule.
	LauncherFailed bool `json:"launcherFailed,omitempty"`
	// TreeKilled reports whether descendants were contained and killed.
	TreeKilled bool `json:"treeKilled"`
	// AppliedLimits lists the resource limits that were actually applied,
	// as "resource=value". Empty when none were requested.
	AppliedLimits []string `json:"appliedLimits,omitempty"`

	Degradations []Degradation `json:"degradations,omitempty"`
	Violations   []Violation   `json:"violations,omitempty"`

	// Network is always NetworkNotIsolated: the sandbox does not isolate the
	// network, and the result says so instead of implying coverage.
	Network string `json:"network"`

	TaskID      string `json:"taskId,omitempty"`
	LaunchError string `json:"launchError,omitempty"`
	// Attribution reports whether violation attribution was available.
	Attribution string `json:"attribution,omitempty"`
}
