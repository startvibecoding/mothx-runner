// Package task owns the per-task context that makes several shell invocations
// behave like one working session: the persistent scratch directory, the
// cache directories, the task working directory, the environment overlay and
// the current sandbox mode.
//
// The context lives on disk because the CLI runs one process per command:
// continuity must survive process boundaries, not just function calls.
package task

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/startvibecoding/mothx-runner/internal/model"
	"github.com/startvibecoding/mothx-runner/internal/policy"
)

// idPattern keeps task identifiers usable as directory names and free of
// path traversal.
var idPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// State is the persisted task context.
type State struct {
	ID                string            `json:"id"`
	Mode              model.Mode        `json:"mode"`
	FailMode          model.FailMode    `json:"failMode"`
	Scope             model.Scope       `json:"scope,omitempty"`
	Profile           model.Profile     `json:"profile,omitempty"`
	Roots             []string          `json:"workspaceRoots"`
	Extra             []string          `json:"extraWritable,omitempty"`
	Deny              []string          `json:"deny,omitempty"`
	Cwd               string            `json:"cwd"`
	Env               map[string]string `json:"env,omitempty"`
	EnvMode           string            `json:"envMode,omitempty"`
	EnvAllow          []string          `json:"envAllow,omitempty"`
	CredentialMask    []string          `json:"credentialMask,omitempty"`
	CredentialMaskEnv []string          `json:"credentialMaskEnv,omitempty"`
	VirtualCommands   bool              `json:"virtualCommands,omitempty"`
	Scratch           string            `json:"scratch"`
	CacheDirs         []string          `json:"cacheDirs,omitempty"`
	ProtectGit        bool              `json:"protectGit,omitempty"`
	// DeniedCommands are commands whose escalation the user rejected. They
	// stay denied: re-running one without a fresh grant is refused.
	DeniedCommands []string  `json:"deniedCommands,omitempty"`
	CreatedAt      time.Time `json:"createdAt"`
	UpdatedAt      time.Time `json:"updatedAt"`
}

// maxDeniedCommands bounds the persisted denial list so that a long task
// cannot grow its state file without limit.
const maxDeniedCommands = 64

// ErrBusy is returned when a task with running commands is removed.
var ErrBusy = errors.New("task still has running commands")

// Task is a task context handle.
type Task struct {
	mu    sync.Mutex
	dir   string
	state State
	// created reports whether this handle created the task on disk, which
	// decides whether Close removes it.
	created bool
	// active counts commands currently running in this task. It decides
	// whether a command gets a private temporary directory.
	active int
}

// BeginCommand marks a command as running and reports whether another
// command is already active in the same task.
func (t *Task) BeginCommand() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	concurrent := t.active > 0
	t.active++
	return concurrent
}

// EndCommand marks a command as finished. It is safe to call once per
// BeginCommand.
func (t *Task) EndCommand() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.active > 0 {
		t.active--
	}
}

// ActiveCommands reports how many commands are running in this task.
func (t *Task) ActiveCommands() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.active
}

// ValidateID rejects identifiers that are unsafe as directory names.
func ValidateID(id string) error {
	if !idPattern.MatchString(id) {
		return fmt.Errorf("invalid task id %q: use letters, digits, dot, dash or underscore (max 64)", id)
	}
	return nil
}

// Dir returns the task directory for id under stateDir.
func Dir(stateDir, id string) (string, error) {
	if err := ValidateID(id); err != nil {
		return "", err
	}
	return filepath.Join(stateDir, "tasks", id), nil
}

// Open loads an existing task or prepares a new one.
//
// A new task is not persisted until Init is called, so that a failed policy
// validation leaves nothing behind.
func Open(stateDir, id string) (*Task, error) {
	dir, err := Dir(stateDir, id)
	if err != nil {
		return nil, err
	}
	t := &Task{dir: dir, state: State{ID: id}}

	raw, err := os.ReadFile(filepath.Join(dir, "task.json"))
	if err != nil {
		if !os.IsNotExist(err) {
			return nil, fmt.Errorf("read task state: %w", err)
		}
		t.created = true
		return t, nil
	}
	if err := json.Unmarshal(raw, &t.state); err != nil {
		return nil, fmt.Errorf("parse task state: %w", err)
	}
	if t.state.ID != id {
		return nil, fmt.Errorf("task state belongs to %q, not %q", t.state.ID, id)
	}
	return t, nil
}

// Exists reports whether a task with this id is already persisted.
func Exists(stateDir, id string) (bool, error) {
	dir, err := Dir(stateDir, id)
	if err != nil {
		return false, err
	}
	if _, err := os.Stat(filepath.Join(dir, "task.json")); err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// Init normalises the policy, creates the task directories and persists the
// context. It is only valid for a task that does not exist yet.
func (t *Task) Init(in policy.Input) (*policy.IR, error) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if !t.created {
		return nil, errors.New("task already exists; use SetMode or SetCwd to change it")
	}

	scratch := filepath.Join(t.dir, "scratch")
	cache := filepath.Join(t.dir, "cache")
	in.ScratchDir = scratch
	if len(in.CacheDirs) == 0 {
		in.CacheDirs = []string{cache}
	}

	ir, err := policy.Normalize(in)
	if err != nil {
		return nil, err
	}

	for _, dir := range []string{t.dir, scratch, cache} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create %s: %w", dir, err)
		}
	}

	now := time.Now().UTC()
	t.state = State{
		ID:                t.state.ID,
		Mode:              ir.Mode,
		FailMode:          ir.FailMode,
		Scope:             ir.Scope,
		Profile:           ir.Profile,
		Roots:             ir.WorkspaceRoots,
		Extra:             ir.ExtraWritable,
		Deny:              denyPaths(ir),
		Cwd:               ir.TaskCwd,
		Env:               ir.Env,
		EnvMode:           ir.EnvMode,
		EnvAllow:          ir.EnvAllow,
		CredentialMask:    ir.CredentialMask,
		CredentialMaskEnv: ir.CredentialMaskEnv,
		VirtualCommands:   ir.VirtualCommands,
		Scratch:           ir.ScratchDir,
		CacheDirs:         ir.CacheDirs,
		ProtectGit:        ir.ProtectGit,
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	if err := t.saveLocked(); err != nil {
		return nil, err
	}
	// The task now exists on disk; it must not be initialised again and it
	// survives Close(false).
	t.created = false
	return ir, nil
}

// PolicyInput rebuilds the policy input from the persisted state.
func (t *Task) PolicyInput() policy.Input {
	t.mu.Lock()
	defer t.mu.Unlock()
	return policy.Input{
		WorkspaceRoots:    append([]string{}, t.state.Roots...),
		ExtraWritable:     append([]string{}, t.state.Extra...),
		Deny:              append([]string{}, t.state.Deny...),
		Mode:              t.state.Mode,
		FailMode:          t.state.FailMode,
		Scope:             t.state.Scope,
		Profile:           t.state.Profile,
		TaskCwd:           t.state.Cwd,
		Env:               copyEnv(t.state.Env),
		EnvMode:           t.state.EnvMode,
		EnvAllow:          append([]string{}, t.state.EnvAllow...),
		CredentialMask:    append([]string{}, t.state.CredentialMask...),
		CredentialMaskEnv: append([]string{}, t.state.CredentialMaskEnv...),
		VirtualCommands:   t.state.VirtualCommands,
		ScratchDir:        t.state.Scratch,
		CacheDirs:         append([]string{}, t.state.CacheDirs...),
		ProtectGit:        t.state.ProtectGit,
	}
}

// ID returns the task identifier.
func (t *Task) ID() string { return t.state.ID }

// Dir returns the task directory.
func (t *Task) Dir() string { return t.dir }

// Scratch returns the task scratch directory.
func (t *Task) Scratch() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.state.Scratch
}

// Scope returns the sandbox scope the task was created with.
func (t *Task) Scope() model.Scope {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.state.Scope
}

// Mode returns the current sandbox mode.
func (t *Task) Mode() model.Mode {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.state.Mode
}

// SetMode switches the sandbox mode and persists it. Switching never undoes
// what earlier commands wrote.
func (t *Task) SetMode(mode model.Mode) error {
	if !mode.Valid() {
		return fmt.Errorf("invalid mode %q", mode)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.state.Mode = mode
	t.state.UpdatedAt = time.Now().UTC()
	return t.saveLocked()
}

// SetCwd updates the task working directory and persists it.
func (t *Task) SetCwd(cwd string) error {
	canonical, err := policy.Canonical(cwd)
	if err != nil {
		return err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.state.Cwd = canonical
	t.state.UpdatedAt = time.Now().UTC()
	return t.saveLocked()
}

// SetEnv sets task-level environment variables and persists them.
func (t *Task) SetEnv(values map[string]string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.state.Env == nil {
		t.state.Env = make(map[string]string, len(values))
	}
	for key, value := range values {
		t.state.Env[key] = value
	}
	t.state.UpdatedAt = time.Now().UTC()
	return t.saveLocked()
}

// MarkCommandDenied records that an escalation for command was rejected. The
// command stays denied until a grant is used for it.
func (t *Task) MarkCommandDenied(command string) error {
	if command == "" {
		return errors.New("empty command")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, existing := range t.state.DeniedCommands {
		if existing == command {
			return nil
		}
	}
	t.state.DeniedCommands = append(t.state.DeniedCommands, command)
	if len(t.state.DeniedCommands) > maxDeniedCommands {
		t.state.DeniedCommands = t.state.DeniedCommands[len(t.state.DeniedCommands)-maxDeniedCommands:]
	}
	t.state.UpdatedAt = time.Now().UTC()
	return t.saveLocked()
}

// IsCommandDenied reports whether command was denied by a rejected
// escalation.
func (t *Task) IsCommandDenied(command string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, existing := range t.state.DeniedCommands {
		if existing == command {
			return true
		}
	}
	return false
}

// ClearCommandDenied lifts a denial, which happens when a grant is used.
func (t *Task) ClearCommandDenied(command string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	filtered := t.state.DeniedCommands[:0]
	for _, existing := range t.state.DeniedCommands {
		if existing != command {
			filtered = append(filtered, existing)
		}
	}
	if len(filtered) == len(t.state.DeniedCommands) {
		return nil
	}
	t.state.DeniedCommands = filtered
	t.state.UpdatedAt = time.Now().UTC()
	return t.saveLocked()
}

// State returns a copy of the persisted state.
func (t *Task) State() State {
	t.mu.Lock()
	defer t.mu.Unlock()
	state := t.state
	state.Roots = append([]string{}, t.state.Roots...)
	state.Extra = append([]string{}, t.state.Extra...)
	state.Deny = append([]string{}, t.state.Deny...)
	state.CacheDirs = append([]string{}, t.state.CacheDirs...)
	state.EnvAllow = append([]string{}, t.state.EnvAllow...)
	state.DeniedCommands = append([]string{}, t.state.DeniedCommands...)
	state.Env = copyEnv(t.state.Env)
	return state
}

// Close removes the task directory. Tasks that were only loaded are left
// alone unless remove is true.
func (t *Task) Close(remove bool) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.active > 0 {
		// Removing the scratch directory out from under a running command
		// would detach its temporary directory silently, and detaching the
		// handle would lose the active count that protects it, so both are
		// refused.
		return ErrBusy
	}
	if !remove && !t.created {
		return nil
	}
	if err := os.RemoveAll(t.dir); err != nil {
		return fmt.Errorf("remove task directory: %w", err)
	}
	return nil
}

func (t *Task) saveLocked() error {
	raw, err := json.MarshalIndent(t.state, "", "  ")
	if err != nil {
		return fmt.Errorf("encode task state: %w", err)
	}
	if err := os.MkdirAll(t.dir, 0o700); err != nil {
		return fmt.Errorf("create task directory: %w", err)
	}
	tmp := filepath.Join(t.dir, "task.json.tmp")
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o600); err != nil {
		return fmt.Errorf("write task state: %w", err)
	}
	if err := os.Rename(tmp, filepath.Join(t.dir, "task.json")); err != nil {
		return fmt.Errorf("commit task state: %w", err)
	}
	return nil
}

func denyPaths(ir *policy.IR) []string {
	out := make([]string, 0, len(ir.Deny))
	for _, entry := range ir.Deny {
		out = append(out, entry.Path)
	}
	return out
}

func copyEnv(src map[string]string) map[string]string {
	if src == nil {
		return nil
	}
	out := make(map[string]string, len(src))
	for key, value := range src {
		out[key] = value
	}
	return out
}

// List returns the ids of the persisted tasks, sorted.
func List(stateDir string) ([]string, error) {
	entries, err := os.ReadDir(filepath.Join(stateDir, "tasks"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var ids []string
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		if _, err := os.Stat(filepath.Join(stateDir, "tasks", entry.Name(), "task.json")); err != nil {
			continue
		}
		ids = append(ids, entry.Name())
	}
	sort.Strings(ids)
	return ids, nil
}

// Sweep removes task directories that were not updated for maxAge and returns
// how many were removed. It is how leaked scratch directories are reclaimed
// after a crash.
func Sweep(stateDir string, maxAge time.Duration, now time.Time) (int, error) {
	ids, err := List(stateDir)
	if err != nil {
		return 0, err
	}
	removed := 0
	for _, id := range ids {
		dir := filepath.Join(stateDir, "tasks", id)
		info, err := os.Stat(filepath.Join(dir, "task.json"))
		if err != nil {
			continue
		}
		if now.Sub(info.ModTime()) < maxAge {
			continue
		}
		if err := os.RemoveAll(dir); err != nil {
			return removed, fmt.Errorf("sweep %s: %w", id, err)
		}
		removed++
	}
	return removed, nil
}

// ResidualBytes reports how much disk the task directories occupy, for
// diagnostics.
func ResidualBytes(stateDir string) (int64, error) {
	var total int64
	root := filepath.Join(stateDir, "tasks")
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if !info.IsDir() {
			total += info.Size()
		}
		return nil
	})
	if err != nil && !os.IsNotExist(err) {
		return 0, err
	}
	return total, nil
}

// SanitizeID trims an identifier and reports whether it is usable.
func SanitizeID(id string) (string, bool) {
	trimmed := strings.TrimSpace(id)
	return trimmed, idPattern.MatchString(trimmed)
}
