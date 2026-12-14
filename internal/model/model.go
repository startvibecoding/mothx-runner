// Package model holds the value types shared by the public SDK and the
// internal packages.
//
// These types live in internal/model so that both the public `runner` package
// and the internal implementation can depend on them without creating an
// import cycle. The public package re-exports them as aliases, so callers
// never need to import this package directly.
package model

import "time"

// Mode is the sandbox mode. It follows mothx's existing vocabulary rather
// than introducing a second naming scheme.
type Mode string

const (
	// ModeStrict makes every workspace root read-only; only explicit extra
	// writable paths and the task scratch directory remain writable.
	ModeStrict Mode = "strict"
	// ModeStandard makes every workspace root writable.
	ModeStandard Mode = "standard"
	// ModeNone disables sandboxing entirely. It is an explicit "no
	// protection" mode, not a wider sandbox profile.
	ModeNone Mode = "none"
)

// Valid reports whether m is a known mode.
func (m Mode) Valid() bool {
	switch m {
	case ModeStrict, ModeStandard, ModeNone:
		return true
	default:
		return false
	}
}

// Scope selects what the sandbox wraps.
type Scope string

const (
	// ScopeCommand wraps one command's shell and its descendants.
	ScopeCommand Scope = "command"
	// ScopeSession keeps one shell alive inside the sandbox for the task and
	// sends commands to it; shell state (cwd, exports) persists by design.
	ScopeSession Scope = "session"
	// ScopeProcess wraps a long-lived process tree that is started through
	// the runner; it does not wrap the runner's own process.
	ScopeProcess Scope = "process"
)

// Valid reports whether s is a known scope.
func (s Scope) Valid() bool {
	return s == ScopeCommand || s == ScopeSession || s == ScopeProcess
}

// FailMode decides what happens when no backend can enforce the policy.
type FailMode string

const (
	// FailRequire refuses to execute when the policy cannot be enforced.
	FailRequire FailMode = "require"
	// FailPrefer degrades to a weaker backend and records the degradation.
	FailPrefer FailMode = "prefer"
	// FailNone runs without a sandbox.
	FailNone FailMode = "none"
)

// Valid reports whether f is a known fail mode.
func (f FailMode) Valid() bool {
	switch f {
	case FailRequire, FailPrefer, FailNone:
		return true
	default:
		return false
	}
}

// Profile selects the sandbox profile. The zero value means the default
// write-scope profile; deny-default is the opt-in high-security Seatbelt
// profile with a default-deny base and explicit allowances.
type Profile string

const (
	// ProfileWriteScope allows everything except writes outside the writable
	// roots. This is the default because it keeps commands usable.
	ProfileWriteScope Profile = "write-scope"
	// ProfileDenyDefault starts from "deny default" and re-allows a minimal
	// set of operations. It is only enforceable by the macOS Seatbelt backend.
	ProfileDenyDefault Profile = "deny-default"
)

// Valid reports whether p is a known profile.
func (p Profile) Valid() bool {
	return p == ProfileWriteScope || p == ProfileDenyDefault
}

// Enforcement reports how much of the policy a backend actually enforces.
type Enforcement string

const (
	// EnforcementFull means every requested dimension is enforced.
	EnforcementFull Enforcement = "full"
	// EnforcementPartial means the backend enforces the policy with known
	// gaps, which must be listed in the result.
	EnforcementPartial Enforcement = "partial"
	// EnforcementNone means no OS-level boundary is applied.
	EnforcementNone Enforcement = "none"
)

// TermReason explains why a command stopped.
type TermReason string

const (
	TermExited        TermReason = "exited"
	TermSignaled      TermReason = "signaled"
	TermTimeout       TermReason = "timeout"
	TermCanceled      TermReason = "canceled"
	TermLaunchFailed  TermReason = "launch-failed"
	TermLimitExceeded TermReason = "limit-exceeded"
)

// Severity classifies a degradation.
type Severity string

const (
	SeverityInfo   Severity = "info"
	SeverityWarn   Severity = "warn"
	SeverityUnsafe Severity = "unsafe"
)

// Degradation records a policy dimension that was not enforced as requested.
type Degradation struct {
	Code      string   `json:"code"`
	Dimension string   `json:"dimension"`
	Reason    string   `json:"reason"`
	Severity  Severity `json:"severity"`
}

// Violation is a kernel-reported denial attributed to a command.
type Violation struct {
	Tag       string    `json:"tag"`
	Rule      string    `json:"rule"`
	Operation string    `json:"operation"`
	Path      string    `json:"path,omitempty"`
	Time      time.Time `json:"time"`
}

// Signature matches the stderr/stdout dialect a backend (or the program it
// runs) produces when the kernel denies an operation.
type Signature struct {
	// Match is a substring, or a regular expression when Regex is true.
	Match string `json:"match"`
	Regex bool   `json:"regex,omitempty"`
	// Stream is "stdout" or "stderr"; empty matches either.
	Stream string `json:"stream,omitempty"`
	// ExitCode, when set, must also match for the signature to fire.
	ExitCode *int `json:"exitCode,omitempty"`
}

// FailureRule matches the output a launcher prints when the launcher itself
// fails, as opposed to the command failing.
type FailureRule struct {
	Match    string `json:"match"`
	Regex    bool   `json:"regex,omitempty"`
	ExitCode *int   `json:"exitCode,omitempty"`
}

// ShellProfile describes the dialect capabilities of a resolved shell.
type ShellProfile struct {
	Family          string `json:"family"`
	POSIX           bool   `json:"posix"`
	StderrRedirect  bool   `json:"stderrRedirect"`
	HereDoc         bool   `json:"hereDoc"`
	Pipe            bool   `json:"pipe"`
	Glob            bool   `json:"glob"`
	JobControl      bool   `json:"jobControl"`
	Chain           bool   `json:"chain"`
	EnvSyntax       string `json:"envSyntax"`
	ExitCode        string `json:"exitCode"`
	UTF8            bool   `json:"utf8"`
	CRLF            bool   `json:"crlf"`
	NoProfile       bool   `json:"noProfile,omitempty"`
	EncodedCommand  bool   `json:"encodedCommand,omitempty"`
	ExplicitExit    bool   `json:"explicitExit,omitempty"`
	TempScriptUsage bool   `json:"tempScriptUsage,omitempty"`
}

// Caps is the set of policy dimensions a backend can enforce.
type Caps struct {
	// WriteScope restricts writes to an explicit set of roots.
	WriteScope bool `json:"writeScope"`
	// DenyEntries enforces read-only / mask entries inside writable roots.
	DenyEntries bool `json:"denyEntries"`
	// DenyExec can block execution of specific binaries.
	DenyExec bool `json:"denyExec"`
	// ProcTree means descendants are contained and killed together.
	ProcTree bool `json:"procTree"`
	// ReadScope restricts reads. Reserved: not implemented in the MVP.
	ReadScope bool `json:"readScope"`
	// Network isolates the network. Reserved: not implemented in the MVP.
	Network bool `json:"network"`
	// DenyDefault can enforce the opt-in deny-default profile.
	DenyDefault bool `json:"denyDefault"`
}

// NetworkNotIsolated is the fixed value reported for the network dimension.
// Network isolation is deliberately not implemented, so every result carries
// this fact instead of implying coverage.
const NetworkNotIsolated = "not-isolated"
