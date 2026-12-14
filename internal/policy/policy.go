// Package policy turns a caller-supplied policy into a normalised,
// backend-independent representation (the PolicyIR) and derives every
// path-level decision from it.
//
// The functions in this package are the single source of truth for "what is
// writable" and "what is denied": sandbox backends and the in-process fence
// must both call them instead of recomputing boundaries on their own.
package policy

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"

	"github.com/startvibecoding/mothx-runner/internal/model"
)

// envNamePattern validates credentialMaskEnv entries.
var envNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// Disposition is how a deny entry is enforced.
type Disposition string

const (
	// DispReadOnly keeps the path readable but rejects every write.
	DispReadOnly Disposition = "read-only"
	// DispMask makes the path completely inaccessible.
	DispMask Disposition = "mask"
	// DispDenyExec blocks execution of a specific binary.
	DispDenyExec Disposition = "deny-exec"
	// DispDeny blocks a non-file resource (for example a macOS mach service).
	DispDeny Disposition = "deny"
)

// Category classifies why an entry is denied.
const (
	CategoryPersistence = "persistence"
	CategoryChannel     = "channel"
	CategoryCaller      = "caller"
	CategoryCredential  = "credential"
)

// DenyEntry is one denied path together with how it is enforced.
//
// Both Path (canonical) and Logical (as spelled by the caller or by the
// scanner) are kept: a symlink swapped between two commands must not be able
// to move a path outside the policy.
type DenyEntry struct {
	Path        string      `json:"path"`
	Logical     string      `json:"logical,omitempty"`
	Disposition Disposition `json:"disposition"`
	Category    string      `json:"category"`
	Reason      string      `json:"reason,omitempty"`
}

// ScanLimits bounds the per-command scan that resolves governance files.
type ScanLimits struct {
	MaxDepth   int
	MaxEntries int
}

// DefaultScanLimits are used when the caller leaves the limits unset.
var DefaultScanLimits = ScanLimits{MaxDepth: 8, MaxEntries: 20000}

// Input is the caller-facing policy description.
type Input struct {
	// WorkspaceRoots are the task's working directories (1..N). The mode
	// decides whether they are writable.
	WorkspaceRoots []string
	// ExtraWritable are explicit writable paths unrelated to the workspace
	// (tool caches and similar). They stay writable in every mode.
	ExtraWritable []string
	// Deny are caller-supplied denied paths. They must not overlap any
	// writable path.
	Deny []string

	Mode     model.Mode
	FailMode model.FailMode
	// Scope selects what the sandbox wraps. Empty means command.
	Scope model.Scope
	// Profile selects the sandbox profile. Empty means the default
	// write-scope profile.
	Profile model.Profile

	// TaskCwd is the task-level working directory. It must live inside a
	// workspace root or an extra writable path.
	TaskCwd string
	// Env is the task-level environment overlay. It persists across commands
	// in the same task; `export` inside a command does not.
	Env map[string]string
	// EnvMode selects how the child environment is built: "clean" (default,
	// necessary variables only), "allowlist" (EnvAllow plus necessary
	// variables) or "inherit" (the whole parent environment).
	EnvMode string
	// EnvAllow lists the variables kept in "allowlist" mode.
	EnvAllow []string

	// ScratchDir is the task-level persistent temporary directory that is
	// bound at /tmp inside the sandbox.
	ScratchDir string
	// CacheDirs are task-level persistent cache directories.
	CacheDirs []string

	// ProtectGit makes the whole .git directory read-only instead of only
	// its governance files.
	ProtectGit bool

	// BaseDir expands relative paths. Defaults to the first workspace root.
	BaseDir string
	// AllowSymlinkRoots opts specific logical paths out of the
	// "symlinked writable root" rejection.
	AllowSymlinkRoots []string
	// CredentialMask opts specific paths into full masking (no read, no write).
	// Empty is the default: credential files stay readable and read-only.
	CredentialMask []string
	// CredentialMaskEnv drops the named variables from the child environment.
	CredentialMaskEnv []string
	// VirtualCommands enables the opt-in virtual file commands (read/write)
	// that translate structured operations into sandbox primitives.
	VirtualCommands bool
	// ScanLimits bounds governance-file scanning. Zero means defaults.
	ScanLimits ScanLimits
}

// IR is the normalised, backend-independent policy.
type IR struct {
	Mode     model.Mode
	FailMode model.FailMode
	Scope    model.Scope
	Profile  model.Profile

	WorkspaceRoots []string
	ExtraWritable  []string
	Deny           []DenyEntry

	TaskCwd  string
	Env      map[string]string
	EnvMode  string
	EnvAllow []string

	ScratchDir string
	CacheDirs  []string

	ProtectGit bool
	ScanLimits ScanLimits

	// CredentialMask holds canonical paths to make completely inaccessible
	// (read and write) when the caller opts into credential masking.
	CredentialMask []string
	// CredentialMaskEnv holds environment variable names to drop from the
	// child environment when the caller opts into credential masking.
	CredentialMaskEnv []string
	// VirtualCommands enables the opt-in virtual file command API.
	VirtualCommands bool
}

// WritableRoots returns the policy-derived writable roots: workspace roots in
// standard mode, extra writable paths only in strict mode, nothing in none
// mode. It is a pure function and the single source of truth for backends and
// the in-process fence.
func WritableRoots(ir *IR) []string {
	switch ir.Mode {
	case model.ModeStandard:
		return dedupe(append(append([]string{}, ir.WorkspaceRoots...), ir.ExtraWritable...))
	case model.ModeStrict:
		return dedupe(append([]string{}, ir.ExtraWritable...))
	default:
		return nil
	}
}

// TaskWritable returns the task infrastructure paths that are always
// writable: the scratch directory and the cache directories.
func TaskWritable(ir *IR) []string {
	out := make([]string, 0, 1+len(ir.CacheDirs))
	if ir.ScratchDir != "" {
		out = append(out, ir.ScratchDir)
	}
	out = append(out, ir.CacheDirs...)
	return dedupe(out)
}

// AllWritable returns every path a command may write to.
func AllWritable(ir *IR) []string {
	return dedupe(append(WritableRoots(ir), TaskWritable(ir)...))
}

// Normalize validates and canonicalises a policy.
func Normalize(in Input) (*IR, error) {
	if !in.Mode.Valid() {
		return nil, fmt.Errorf("invalid sandbox mode %q", in.Mode)
	}
	fail := in.FailMode
	if fail == "" {
		fail = DefaultFailMode(in.Mode)
	}
	if !fail.Valid() {
		return nil, fmt.Errorf("invalid fail mode %q", in.FailMode)
	}
	scope := in.Scope
	if scope == "" {
		scope = model.ScopeCommand
	}
	if !scope.Valid() {
		return nil, fmt.Errorf("invalid sandbox scope %q", in.Scope)
	}
	profile := in.Profile
	if profile == "" {
		profile = model.ProfileWriteScope
	}
	if !profile.Valid() {
		return nil, fmt.Errorf("invalid sandbox profile %q", in.Profile)
	}
	if profile == model.ProfileDenyDefault && in.Mode == model.ModeNone {
		return nil, errors.New("the deny-default profile requires a sandboxing mode")
	}
	if len(in.WorkspaceRoots) == 0 {
		return nil, errors.New("at least one workspace root is required")
	}

	base := in.BaseDir
	if base == "" {
		base = in.WorkspaceRoots[0]
	}
	allowSymlinks := append(defaultSymlinkAllowlist(), in.AllowSymlinkRoots...)

	roots, err := normalizeWritable("workspaceRoots", in.WorkspaceRoots, base, allowSymlinks)
	if err != nil {
		return nil, err
	}
	extra, err := normalizeWritable("extraWritable", in.ExtraWritable, base, allowSymlinks)
	if err != nil {
		return nil, err
	}

	ir := &IR{
		Mode:           in.Mode,
		FailMode:       fail,
		Scope:          scope,
		Profile:        profile,
		WorkspaceRoots: roots,
		ExtraWritable:  extra,
		ProtectGit:     in.ProtectGit,
		ScanLimits:     in.ScanLimits,
		EnvMode:        normalizeEnvMode(in.EnvMode),
		EnvAllow:       append([]string{}, in.EnvAllow...),
	}
	if ir.ScanLimits.MaxDepth <= 0 {
		ir.ScanLimits.MaxDepth = DefaultScanLimits.MaxDepth
	}
	if ir.ScanLimits.MaxEntries <= 0 {
		ir.ScanLimits.MaxEntries = DefaultScanLimits.MaxEntries
	}

	for _, raw := range in.CredentialMask {
		if raw == "" {
			return nil, errors.New("credentialMask contains an empty path")
		}
		_, canonical, err := expandBoth(raw, base)
		if err != nil {
			return nil, fmt.Errorf("normalize credentialMask %q: %w", raw, err)
		}
		ir.CredentialMask = append(ir.CredentialMask, canonical)
	}
	ir.CredentialMask = dedupe(ir.CredentialMask)
	for _, name := range in.CredentialMaskEnv {
		if !envNamePattern.MatchString(name) {
			return nil, fmt.Errorf("invalid credentialMaskEnv entry %q", name)
		}
		ir.CredentialMaskEnv = append(ir.CredentialMaskEnv, name)
	}
	ir.CredentialMaskEnv = dedupe(ir.CredentialMaskEnv)
	ir.VirtualCommands = in.VirtualCommands

	// Caller deny entries must never overlap a writable path: a deny that
	// overlaps an allow is ambiguous and is rejected instead of guessed.
	writable := append(append([]string{}, roots...), extra...)
	for _, raw := range in.Deny {
		entry, err := normalizeDeny(raw, base)
		if err != nil {
			return nil, err
		}
		for _, allow := range writable {
			if Overlaps(entry.Path, allow) || Overlaps(entry.Logical, allow) {
				return nil, fmt.Errorf("denied path %q overlaps writable path %q", raw, allow)
			}
		}
		ir.Deny = append(ir.Deny, entry)
	}

	if in.ScratchDir != "" {
		scratch, err := expandAndCanonical("scratchDir", in.ScratchDir, base)
		if err != nil {
			return nil, err
		}
		ir.ScratchDir = scratch
	}
	for _, raw := range in.CacheDirs {
		dir, err := expandAndCanonical("cacheDirs", raw, base)
		if err != nil {
			return nil, err
		}
		ir.CacheDirs = append(ir.CacheDirs, dir)
	}
	ir.CacheDirs = dedupe(ir.CacheDirs)

	cwd := in.TaskCwd
	if cwd == "" {
		cwd = roots[0]
	}
	cwdCanonical, err := expandAndCanonical("taskCwd", cwd, base)
	if err != nil {
		return nil, err
	}
	if in.Mode != model.ModeNone {
		if !containedIn(cwdCanonical, append(append([]string{}, roots...), extra...)) {
			return nil, fmt.Errorf("task working directory %q is outside every workspace root and extra writable path", cwd)
		}
	}
	ir.TaskCwd = cwdCanonical

	if len(in.Env) > 0 {
		ir.Env = make(map[string]string, len(in.Env))
		for k, v := range in.Env {
			ir.Env[k] = v
		}
	}

	return ir, nil
}

// EnvMode values.
const (
	EnvModeClean     = "clean"
	EnvModeAllowlist = "allowlist"
	EnvModeInherit   = "inherit"
)

func normalizeEnvMode(mode string) string {
	switch mode {
	case EnvModeAllowlist, EnvModeInherit:
		return mode
	default:
		return EnvModeClean
	}
}

// DefaultFailMode derives the fail mode from the sandbox mode when the caller
// does not set one explicitly.
func DefaultFailMode(mode model.Mode) model.FailMode {
	switch mode {
	case model.ModeStrict:
		return model.FailRequire
	case model.ModeStandard:
		return model.FailPrefer
	default:
		return model.FailNone
	}
}

func normalizeWritable(field string, paths []string, base string, allowSymlinks []string) ([]string, error) {
	out := make([]string, 0, len(paths))
	for _, raw := range paths {
		if raw == "" {
			return nil, fmt.Errorf("%s contains an empty path", field)
		}
		logical, canonical, err := expandBoth(raw, base)
		if err != nil {
			return nil, fmt.Errorf("normalize %s %q: %w", field, raw, err)
		}
		if err := checkSymlink(field, raw, logical, canonical, allowSymlinks); err != nil {
			return nil, err
		}
		out = append(out, canonical)
	}
	return dedupe(out), nil
}

func checkSymlink(field, raw, logical, canonical string, allowSymlinks []string) error {
	if runtime.GOOS == "windows" {
		// Reparse points and junctions are common on Windows; the check is
		// not meaningful there and is skipped deliberately.
		return nil
	}
	if logical == canonical {
		return nil
	}
	for _, allowed := range allowSymlinks {
		if Contains(allowed, logical) || Contains(allowed, canonical) {
			return nil
		}
	}
	component, ok := SymlinkComponent(logical)
	if !ok {
		component = logical
	}
	return fmt.Errorf("%s %q resolves through symlink %q; symlinked writable roots are not supported (add it to AllowSymlinkRoots if you trust the target)", field, raw, component)
}

func normalizeDeny(raw, base string) (DenyEntry, error) {
	if raw == "" {
		return DenyEntry{}, errors.New("deny contains an empty path")
	}
	logical, canonical, err := expandBoth(raw, base)
	if err != nil {
		return DenyEntry{}, fmt.Errorf("normalize deny %q: %w", raw, err)
	}
	return DenyEntry{
		Path:        canonical,
		Logical:     logical,
		Disposition: DispReadOnly,
		Category:    CategoryCaller,
		Reason:      "caller policy",
	}, nil
}

func expandAndCanonical(field, raw, base string) (string, error) {
	_, canonical, err := expandBoth(raw, base)
	if err != nil {
		return "", fmt.Errorf("normalize %s %q: %w", field, raw, err)
	}
	return canonical, nil
}

func expandBoth(raw, base string) (logical string, canonical string, err error) {
	path := raw
	if !filepath.IsAbs(path) {
		path = filepath.Join(base, path)
	}
	logical, err = Logical(path)
	if err != nil {
		return "", "", err
	}
	canonical, err = Canonical(path)
	if err != nil {
		return "", "", err
	}
	return logical, canonical, nil
}

func containedIn(path string, parents []string) bool {
	for _, parent := range parents {
		if Contains(parent, path) {
			return true
		}
	}
	return false
}

func dedupe(paths []string) []string {
	seen := make(map[string]struct{}, len(paths))
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		if p == "" {
			continue
		}
		key := Key(p)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, p)
	}
	return out
}

// defaultSymlinkAllowlist returns the system aliases that are symlinks by
// design and therefore must not trip the symlinked-writable-root check.
func defaultSymlinkAllowlist() []string {
	if runtime.GOOS == "darwin" {
		return []string{"/tmp", "/var", "/etc"}
	}
	return nil
}

// SortMounts orders paths so that parents are mounted before children. It is
// used by backends that apply mounts in order (bubblewrap) and by the deny
// overrides that must win over the writable root that contains them.
func SortMounts(paths []string) []string {
	out := append([]string{}, paths...)
	sort.SliceStable(out, func(i, j int) bool {
		li, lj := len(out[i]), len(out[j])
		if li != lj {
			return li < lj
		}
		return out[i] < out[j]
	})
	return out
}
