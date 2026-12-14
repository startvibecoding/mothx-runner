//go:build darwin

package attribution

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/startvibecoding/mothx-runner/internal/model"
)

const (
	logTool         = "/usr/bin/log"
	streamPredicate = `process == "kernel" AND eventMessage CONTAINS "Sandbox:"`
)

// Monitor streams kernel sandbox denials while one command runs.
type Monitor struct {
	tag    string
	cmd    *exec.Cmd
	cancel context.CancelFunc
	stderr bytes.Buffer

	mu          sync.Mutex
	rootPID     int
	started     time.Time
	ended       time.Time
	pending     []parsedEvent
	violations  []model.Violation
	parentCache map[int]int
	stopping    bool
	canceled    bool
	exitedEarly bool
	errorText   string

	exited chan struct{}
}

// Start launches the unified-log stream. A failure here is reported by the
// caller as "unavailable" and never blocks the command.
func Start(opts Options) (*Monitor, error) {
	if runtime.GOOS != "darwin" {
		return nil, ErrUnsupported
	}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, logTool, "stream", "--style", "compact", "--predicate", streamPredicate)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return nil, fmt.Errorf("log stream stdout: %w", err)
	}

	m := &Monitor{
		tag:         opts.Tag,
		cmd:         cmd,
		cancel:      cancel,
		parentCache: make(map[int]int),
		started:     time.Now(),
		exited:      make(chan struct{}),
	}
	cmd.Stderr = &m.stderr
	if err := cmd.Start(); err != nil {
		cancel()
		return nil, fmt.Errorf("start log stream: %w", err)
	}
	go m.read(stdout)
	return m, nil
}

func (m *Monitor) read(r io.Reader) {
	defer close(m.exited)

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for scanner.Scan() {
		ev, ok := parseEvent(scanner.Text())
		if !ok {
			continue
		}
		m.consider(ev)
	}

	waitErr := m.cmd.Wait()
	m.mu.Lock()
	if !m.canceled {
		m.exitedEarly = true
		m.errorText = strings.TrimSpace(m.stderr.String())
		if m.errorText == "" && waitErr != nil {
			m.errorText = waitErr.Error()
		}
	}
	m.mu.Unlock()
}

// SetRootPID tells the monitor which process tree belongs to this command.
// Events seen before this call are buffered and filtered retroactively.
func (m *Monitor) SetRootPID(pid int) {
	if pid <= 0 {
		return
	}
	m.mu.Lock()
	m.rootPID = pid
	pending := m.pending
	m.pending = nil
	m.mu.Unlock()

	for _, ev := range pending {
		if m.descendantOf(pid, ev.PID) {
			m.addViolation(ev)
		}
	}
}

func (m *Monitor) consider(ev parsedEvent) {
	if benignDenial(ev.Operation, ev.Path) {
		return
	}

	m.mu.Lock()
	root := m.rootPID
	if root == 0 {
		if len(m.pending) < 256 {
			m.pending = append(m.pending, ev)
		}
		m.mu.Unlock()
		return
	}
	m.mu.Unlock()

	if m.descendantOf(root, ev.PID) {
		m.addViolation(ev)
	}
}

func (m *Monitor) addViolation(ev parsedEvent) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.violations = append(m.violations, model.Violation{
		Tag:       m.tag,
		Rule:      "kernel-sandbox",
		Operation: ev.Operation,
		Path:      ev.Path,
		Time:      ev.Time,
	})
}

func (m *Monitor) descendantOf(root, pid int) bool {
	if pid <= 0 {
		return false
	}
	if pid == root {
		return true
	}
	for depth := 0; depth < 64; depth++ {
		ppid, ok := m.parentPID(pid)
		if !ok {
			return false
		}
		if ppid == root {
			return true
		}
		if ppid <= 1 {
			return false
		}
		pid = ppid
	}
	return false
}

func (m *Monitor) parentPID(pid int) (int, bool) {
	m.mu.Lock()
	if ppid, ok := m.parentCache[pid]; ok {
		m.mu.Unlock()
		return ppid, true
	}
	m.mu.Unlock()

	out, err := exec.Command("/bin/ps", "-o", "ppid=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return 0, false
	}
	ppid, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil {
		return 0, false
	}
	m.mu.Lock()
	m.parentCache[pid] = ppid
	m.mu.Unlock()
	return ppid, true
}

// Stop ends the stream and returns what was observed. It is idempotent.
func (m *Monitor) Stop() Report {
	m.mu.Lock()
	if m.stopping {
		m.mu.Unlock()
		<-m.exited
		return m.report()
	}
	m.stopping = true
	early := m.exitedEarly
	m.mu.Unlock()

	if !early {
		// The stream runs during the command; give it a short drain window for
		// events produced around process exit, then stop it.
		time.Sleep(50 * time.Millisecond)
		m.mu.Lock()
		m.canceled = true
		m.mu.Unlock()
		m.cancel()
	}

	select {
	case <-m.exited:
	case <-time.After(2 * time.Second):
		if m.cmd.Process != nil {
			_ = m.cmd.Process.Kill()
		}
		<-m.exited
	}
	return m.report()
}

// Recover re-reads the unified log for the command window and keeps events
// whose target is one of the known deny/mask paths. It exists for short-lived
// children: the live stream can miss an event whose process has already exited
// before its ancestry is checked, while the path identifies the command's own
// masked credential or protected file unambiguously. It is a best-effort
// fallback and never affects execution.
func (m *Monitor) Recover(paths []string) []model.Violation {
	if len(paths) == 0 {
		return nil
	}
	m.mu.Lock()
	root := m.rootPID
	start := m.started
	end := m.ended
	m.mu.Unlock()
	if root <= 0 || start.IsZero() {
		return nil
	}
	if end.IsZero() {
		end = time.Now()
	}

	seconds := int(time.Since(start).Seconds()) + 2
	if seconds < 2 {
		seconds = 2
	}
	if seconds > 3600 {
		seconds = 3600
	}
	out, err := exec.Command(logTool, "show", "--last", fmt.Sprintf("%ds", seconds),
		"--style", "compact", "--predicate", streamPredicate).Output()
	if err != nil {
		return nil
	}

	var recovered []model.Violation
	scanner := bufio.NewScanner(bytes.NewReader(out))
	scanner.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for scanner.Scan() {
		ev, ok := parseEvent(scanner.Text())
		if !ok {
			continue
		}
		if ev.Time.Before(start) || ev.Time.After(end.Add(2*time.Second)) {
			continue
		}
		if !matchesKnownPath(ev.Path, paths) {
			continue
		}
		m.addViolation(ev)
	}
	m.mu.Lock()
	recovered = append(recovered, m.violations...)
	m.mu.Unlock()
	return recovered
}

func matchesKnownPath(path string, paths []string) bool {
	if path == "" {
		return false
	}
	for _, known := range paths {
		if path == known || strings.HasPrefix(path, strings.TrimSuffix(known, "/")+"/") {
			return true
		}
	}
	return false
}

func (m *Monitor) report() Report {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ended = time.Now()
	status := StatusOK
	if m.exitedEarly {
		status = StatusFailed
	}
	return Report{
		Status:     status,
		Violations: append([]model.Violation{}, m.violations...),
		Error:      m.errorText,
	}
}
