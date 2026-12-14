// Package attribution turns kernel sandbox denials into structured violations.
//
// macOS is the only platform with a usable channel today: the kernel logs
// denials to the unified log as
//
//	(Sandbox) Sandbox: zsh(1234) deny(1) file-write-create /private/tmp/x
//
// The kernel log does not carry the profile tag (verified on macOS 26.5), so
// commands are correlated by process tree: the runner knows the shell pid and
// accepts events from that pid and its descendants.
package attribution

import (
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/startvibecoding/mothx-runner/internal/model"
)

// ErrUnsupported means this platform has no attribution channel.
var ErrUnsupported = errors.New("violation attribution is only available on macOS")

// Status reports whether the attribution channel was available.
type Status string

const (
	StatusOK          Status = "ok"
	StatusFailed      Status = "failed"
	StatusUnavailable Status = "unavailable"
)

// Options configures one command monitor.
type Options struct {
	// Tag is the runner command tag; it labels the violations.
	Tag string
}

// Report is the attribution outcome for one command.
type Report struct {
	Status     Status
	Violations []model.Violation
	// Error describes why a non-ok channel failed; it never affects the command.
	Error string
}

// violationPattern matches the compact unified-log line emitted by the kernel.
var violationPattern = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+)\s+\S+\s+\S+\s+\(Sandbox\)\s+Sandbox:\s+(.+?)\((\d+)\)\s+deny\(\d+\)\s+([^\s]+)(?:\s+(.*))?$`)

// parsedEvent is one line before it is attributed to a command.
type parsedEvent struct {
	PID       int
	Operation string
	Path      string
	Time      time.Time
}

func parseEvent(line string) (parsedEvent, bool) {
	m := violationPattern.FindStringSubmatch(line)
	if m == nil {
		return parsedEvent{}, false
	}
	when, err := time.ParseInLocation("2006-01-02 15:04:05.999", m[1], time.Local)
	if err != nil {
		return parsedEvent{}, false
	}
	pid, err := parseInt(m[3])
	if err != nil {
		return parsedEvent{}, false
	}
	op := m[4]
	path := strings.TrimSpace(m[5])
	if !strings.HasPrefix(path, "/") {
		path = ""
	}
	return parsedEvent{PID: pid, Operation: op, Path: path, Time: when}, true
}

// benignDenial drops the startup noise every shell produces under a
// write-denying profile: it probes the DTrace helper and writes to the tty
// before running the requested command. Both events are attributed to the
// command by pid but have nothing to do with what the caller asked for.
func benignDenial(operation, path string) bool {
	if operation != "file-write-data" {
		return false
	}
	return path == "/dev/dtracehelper" || path == "/dev/tty"
}
