// Package audit writes structured audit records.
//
// Auditing is the detective control that compensates for the dimensions the
// sandbox deliberately does not cover (network, reads). A record therefore
// states what was run, under which policy, with which backend, and what the
// backend could not enforce — and it never contains environment values.
package audit

import (
	"encoding/json"
	"io"
	"sync"
	"time"

	"github.com/startvibecoding/mothx-runner/internal/model"
)

// Record is one executed command.
type Record struct {
	Time    time.Time `json:"time"`
	TaskID  string    `json:"taskId,omitempty"`
	Command string    `json:"command,omitempty"`
	Argv    []string  `json:"argv,omitempty"`

	Backend         string            `json:"backend"`
	Mode            model.Mode        `json:"mode"`
	Scope           model.Scope       `json:"scope,omitempty"`
	Profile         model.Profile     `json:"profile,omitempty"`
	Enforcement     model.Enforcement `json:"enforcement"`
	EnforcementGaps []string          `json:"enforcementGaps,omitempty"`
	Shell           string            `json:"shell,omitempty"`
	WritableRoots   []string          `json:"writableRoots,omitempty"`
	DeniedPaths     []string          `json:"deniedPaths,omitempty"`
	// EnvKeys lists the variable names the command ran with. Values are
	// never recorded.
	EnvKeys []string `json:"envKeys,omitempty"`

	ExitCode        int              `json:"exitCode"`
	Signal          int              `json:"signal,omitempty"`
	Reason          model.TermReason `json:"reason"`
	DurationMs      int64            `json:"durationMs"`
	TruncatedStdout int64            `json:"truncatedStdout,omitempty"`
	TruncatedStderr int64            `json:"truncatedStderr,omitempty"`

	Denied         bool                `json:"denied,omitempty"`
	LauncherFailed bool                `json:"launcherFailed,omitempty"`
	TreeKilled     bool                `json:"treeKilled"`
	AppliedLimits  []string            `json:"appliedLimits,omitempty"`
	Degradations   []model.Degradation `json:"degradations,omitempty"`
	Network        string              `json:"network"`
	LaunchError    string              `json:"launchError,omitempty"`
}

// Auditor receives records. Implementations must not block the command path
// for long and must never panic.
type Auditor interface {
	Record(rec Record)
}

// Func adapts a function to Auditor.
type Func func(rec Record)

// Record implements Auditor.
func (f Func) Record(rec Record) { f(rec) }

// JSONL writes records as JSON lines.
type JSONL struct {
	mu      sync.Mutex
	encoder *json.Encoder
}

// NewJSONL writes records to w, one JSON object per line.
func NewJSONL(w io.Writer) *JSONL {
	return &JSONL{encoder: json.NewEncoder(w)}
}

// Record implements Auditor.
func (j *JSONL) Record(rec Record) {
	j.mu.Lock()
	defer j.mu.Unlock()
	// Auditing must never break the command path.
	_ = j.encoder.Encode(rec)
}

// EnvKeys extracts the variable names from "KEY=VALUE" entries.
func EnvKeys(env []string) []string {
	keys := make([]string, 0, len(env))
	for _, entry := range env {
		for i := 0; i < len(entry); i++ {
			if entry[i] == '=' {
				if i > 0 {
					keys = append(keys, entry[:i])
				}
				break
			}
		}
	}
	return keys
}
