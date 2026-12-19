package runner

import (
	"context"
	"fmt"
	"time"

	"github.com/startvibecoding/mothx-runner/internal/model"
	"github.com/startvibecoding/mothx-runner/internal/task"
)

// BackendReport describes one backend as doctor sees it.
type BackendReport struct {
	Name       string     `json:"name"`
	Caps       model.Caps `json:"caps"`
	IsNone     bool       `json:"isNone,omitempty"`
	Available  bool       `json:"available"`
	ProbeError string     `json:"probeError,omitempty"`
}

// ShellCandidateReport describes one shell candidate as doctor sees it.
type ShellCandidateReport struct {
	Candidate string             `json:"candidate"`
	Path      string             `json:"path,omitempty"`
	Family    string             `json:"family"`
	Profile   model.ShellProfile `json:"profile"`
	Available bool               `json:"available"`
	Error     string             `json:"error,omitempty"`
}

type JobCapabilities struct {
	Scopes         []Scope `json:"scopes"`
	StdinPipe      bool    `json:"stdinPipe"`
	StreamOutput   bool    `json:"streamOutput"`
	SeparateStderr bool    `json:"separateStderr"`
	Wait           bool    `json:"wait"`
	Cancel         bool    `json:"cancel"`
	PTY            bool    `json:"pty"`
}

func SDKJobCapabilities() JobCapabilities {
	return JobCapabilities{
		Scopes: []Scope{ScopeCommand, ScopeProcess}, StdinPipe: true,
		StreamOutput: true, SeparateStderr: true, Wait: true, Cancel: true,
	}
}

// DoctorReport is the diagnostic output of Doctor.
type DoctorReport struct {
	SDKJobs  JobCapabilities `json:"sdkJobs"`
	GOOS     string          `json:"goos"`
	StateDir string          `json:"stateDir"`

	Backends        []BackendReport        `json:"backends"`
	ShellCandidates []ShellCandidateReport `json:"shellCandidates"`
	SelectedShell   string                 `json:"selectedShell,omitempty"`

	Tasks         []string `json:"tasks,omitempty"`
	ResidualBytes int64    `json:"residualBytes"`

	Notes []string `json:"notes,omitempty"`
}

// SweepTasks removes task contexts that have not been updated for olderThan.
//
// It is never automatic: a long-running command does not touch the task state
// file, so an age-based sweep cannot tell "idle" from "busy" without the
// in-process active count. Callers (and the CLI) decide when it is safe.
func (r *Runner) SweepTasks(olderThan time.Duration) (int, error) {
	if olderThan <= 0 {
		return 0, fmt.Errorf("sweep age must be positive, got %s", olderThan)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, handle := range r.tasks {
		if handle.ActiveCommands() > 0 {
			return 0, task.ErrBusy
		}
	}
	return task.Sweep(r.opts.StateDir, olderThan, time.Now())
}

// Doctor reports what this host can and cannot do.
//
// Unlike selection, doctor probes every backend and every shell candidate:
// its job is to explain the host, not to pick the cheapest path.
func (r *Runner) Doctor(ctx context.Context) (*DoctorReport, error) {
	report := &DoctorReport{GOOS: r.opts.GOOS, StateDir: r.opts.StateDir, SDKJobs: SDKJobCapabilities()}

	chain := r.chain.Candidates()
	if len(r.chainOverride) > 0 {
		chain = r.chainOverride
	}
	for _, candidate := range chain {
		entry := BackendReport{Name: candidate.Name(), Caps: candidate.Caps()}
		if marker, ok := candidate.(interface{ IsNone() bool }); ok && marker.IsNone() {
			entry.IsNone = true
		}
		if err := candidate.Probe(ctx); err != nil {
			entry.ProbeError = err.Error()
		} else {
			entry.Available = true
		}
		report.Backends = append(report.Backends, entry)
	}

	r.shells.ResetProbeCache()
	for _, candidate := range r.shells.Candidates() {
		inspection := r.shells.Inspect(ctx, candidate)
		entry := ShellCandidateReport{
			Candidate: inspection.Candidate,
			Path:      inspection.Path,
			Family:    inspection.Family,
			Profile:   inspection.Profile,
		}
		if inspection.Err != nil {
			entry.Error = inspection.Err.Error()
		} else {
			entry.Available = true
		}
		report.ShellCandidates = append(report.ShellCandidates, entry)
	}

	if resolved, _, err := r.shells.Resolve(ctx, "", false); err == nil {
		report.SelectedShell = resolved.Path
	} else {
		report.Notes = append(report.Notes, "no usable shell: "+err.Error())
	}

	if ids, err := task.List(r.opts.StateDir); err == nil {
		report.Tasks = ids
	}
	if size, err := task.ResidualBytes(r.opts.StateDir); err == nil {
		report.ResidualBytes = size
	}

	if !anyEnforcing(report.Backends) {
		report.Notes = append(report.Notes,
			fmt.Sprintf("no backend on %s can enforce a write scope; commands run unsandboxed unless the fail mode is %q",
				r.opts.GOOS, FailRequire))
	}
	report.Notes = append(report.Notes, "network isolation is not implemented; results always report network="+NetworkNotIsolated)

	return report, nil
}

func anyEnforcing(backends []BackendReport) bool {
	for _, backend := range backends {
		if backend.Available && backend.Caps.WriteScope {
			return true
		}
	}
	return false
}
