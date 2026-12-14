package runner

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/startvibecoding/mothx-runner/internal/attribution"
	"github.com/startvibecoding/mothx-runner/internal/exec"
	"github.com/startvibecoding/mothx-runner/internal/model"
	"github.com/startvibecoding/mothx-runner/internal/policy"
)

// sessionShell is one persistent shell inside the sandbox.
//
// The shell reads protocol lines from stdin, sources a per-command file with
// stdout/stderr redirected to host scratch files, and prints a marker with the
// exit code. Shell state (cwd, exports) persists because the command file is
// sourced in the current shell. Command output is materialised in files, so
// session commands do not stream.
type sessionShell struct {
	id        string
	start     *prepared
	proc      *exec.Process
	stdin     *os.File
	stdinPath string
	marker    chan int
	done      chan struct{}
	outcome   *exec.Outcome
	stderr    syncBuffer
	cancel    context.CancelFunc
	dir       string

	closeOnce sync.Once
	cmdMu     sync.Mutex
}

// errSessionClosed is returned when the persistent shell died between
// commands; the next command starts a new session.
var errSessionClosed = errors.New("persistent shell exited")

func (t *Task) runSession(ctx context.Context, req Request, override *Mode) (*Result, error) {
	if override != nil {
		return nil, errors.New("session scope cannot escalate without restarting the shell; use a new task or command scope")
	}
	if t.runner.opts.GOOS == "windows" {
		return nil, errors.New("session scope is not implemented on Windows")
	}

	t.handle.BeginCommand()
	defer t.handle.EndCommand()

	s, err := t.runner.sessionFor(ctx, t, req)
	if err != nil {
		return nil, err
	}
	return s.run(ctx, t, req)
}

// closeSession stops and forgets a task's persistent shell.
func (r *Runner) closeSession(id string) {
	r.mu.Lock()
	s := r.sessions[id]
	delete(r.sessions, id)
	r.mu.Unlock()
	if s != nil {
		s.close()
	}
}

func (r *Runner) sessionFor(ctx context.Context, t *Task, req Request) (*sessionShell, error) {
	// Serialising creation avoids two concurrent first commands starting two
	// shells for the same task.
	r.sessionStart.Lock()
	defer r.sessionStart.Unlock()

	id := t.handle.ID()
	r.mu.Lock()
	s := r.sessions[id]
	r.mu.Unlock()
	if s != nil && !s.dead() {
		return s, nil
	}
	if s != nil {
		s.close()
	}

	started, err := r.startSession(ctx, t, req)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	r.sessions[id] = started
	r.mu.Unlock()
	return started, nil
}

func (r *Runner) startSession(ctx context.Context, t *Task, req Request) (*sessionShell, error) {
	nonce, err := randomID("sess")
	if err != nil {
		return nil, err
	}
	script := sessionLoop(nonce)
	p, err := r.prepare(ctx, t.handle, Request{
		Command:      script,
		Shell:        req.Shell,
		RequirePOSIX: true,
		WorkDir:      req.WorkDir,
		Env:          req.Env,
	}, nil, false)
	if err != nil {
		return nil, err
	}
	if !p.shellProfile.POSIX {
		p.runCleanup()
		return nil, fmt.Errorf("session scope needs a POSIX shell, got %s", p.shellPath)
	}

	outR, outW := io.Pipe()
	base, cancel := context.WithCancel(context.Background())
	s := &sessionShell{
		id:     t.handle.ID(),
		start:  p,
		marker: make(chan int, 4),
		done:   make(chan struct{}),
		cancel: cancel,
		dir:    filepath.Join(p.ir.ScratchDir, "session"),
	}
	stdin, stdinPath, err := openSessionStdin(s.dir)
	if err != nil {
		p.runCleanup()
		cancel()
		_ = outW.Close()
		return nil, err
	}
	s.stdin = stdin
	s.stdinPath = stdinPath
	proc, err := exec.Start(base, exec.Options{
		Argv:      p.argv,
		Env:       p.env,
		Dir:       p.dir,
		Stdin:     stdin,
		Stdout:    outW,
		Stderr:    &s.stderr,
		MaxOutput: r.opts.MaxOutput,
		Cleanup:   p.cleanup,
	})
	if err != nil {
		cancel()
		_ = stdin.Close()
		_ = outW.Close()
		_ = os.Remove(stdinPath)
		return nil, fmt.Errorf("start session shell: %w", err)
	}
	s.proc = proc
	go func() {
		s.outcome = proc.Wait()
		_ = outW.Close()
		close(s.done)
	}()
	go s.scanMarkers(outR, nonce)
	return s, nil
}

func sessionLoop(nonce string) string {
	return "while IFS= read -r __mothx_line; do\n" +
		"  eval \"$__mothx_line\"\n" +
		"  __mothx_code=$?\n" +
		"  printf '\\036" + nonce + "-E:%d\\037\\n' \"$__mothx_code\"\n" +
		"done\n"
}

func (s *sessionShell) scanMarkers(r io.Reader, nonce string) {
	defer close(s.marker)
	prefix := "\x1e" + nonce + "-E:"
	suffix := "\x1f"
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, prefix) || !strings.HasSuffix(line, suffix) {
			continue
		}
		raw := strings.TrimSuffix(strings.TrimPrefix(line, prefix), suffix)
		code, err := strconv.Atoi(raw)
		if err != nil {
			continue
		}
		s.marker <- code
	}
}

func (s *sessionShell) dead() bool {
	select {
	case <-s.done:
		return true
	default:
		return false
	}
}

func (s *sessionShell) close() {
	s.closeOnce.Do(func() {
		if s.stdin != nil {
			_ = s.stdin.Close()
		}
		s.cancel()
		if s.proc != nil {
			s.proc.Kill()
		}
		select {
		case <-s.done:
		case <-time.After(3 * time.Second):
		}
		if s.stdinPath != "" {
			_ = os.Remove(s.stdinPath)
		}
	})
}

func (s *sessionShell) run(ctx context.Context, t *Task, req Request) (*Result, error) {
	s.cmdMu.Lock()
	defer s.cmdMu.Unlock()

	if s.dead() {
		return nil, errSessionClosed
	}
	tag, err := randomID("cmd")
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return nil, fmt.Errorf("create session command directory: %w", err)
	}
	base := filepath.Join(s.dir, tag)
	cmdPath := base + ".sh"
	inPath := base + ".in"
	outPath := base + ".out"
	errPath := base + ".err"
	defer func() {
		for _, path := range []string{cmdPath, inPath, outPath, errPath} {
			_ = os.Remove(path)
		}
	}()

	body, err := s.commandBody(t, req)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(cmdPath, []byte(body), 0o600); err != nil {
		return nil, fmt.Errorf("write session command: %w", err)
	}
	if err := s.writeStdin(inPath, req); err != nil {
		return nil, err
	}
	if err := os.WriteFile(outPath, nil, 0o600); err != nil {
		return nil, fmt.Errorf("create session output: %w", err)
	}
	if err := os.WriteFile(errPath, nil, 0o600); err != nil {
		return nil, fmt.Errorf("create session error output: %w", err)
	}

	line := fmt.Sprintf(". %s < %s > %s 2> %s", quotePath(cmdPath), quotePath(inPath), quotePath(outPath), quotePath(errPath))

	var monitor *attribution.Monitor
	if t.runner.opts.GOOS == "darwin" && s.start.confined.Backend == "sandbox-exec" {
		if m, startErr := attribution.Start(attribution.Options{Tag: tag}); startErr == nil {
			m.SetRootPID(s.proc.PID())
			monitor = m
		}
	}

	s.stderr.reset()
	started := time.Now()
	if _, err := io.WriteString(s.stdin, line+"\n"); err != nil {
		if monitor != nil {
			monitor.Stop()
		}
		s.close()
		return nil, fmt.Errorf("write session command: %w", err)
	}

	code := -1
	reason := model.TermExited
	var notes []string
	var timer <-chan time.Time
	if req.Limits.Timeout > 0 {
		tm := time.NewTimer(req.Limits.Timeout)
		defer tm.Stop()
		timer = tm.C
	}

	select {
	case marker, ok := <-s.marker:
		if ok {
			code = marker
		} else {
			// Shell exited: a command used exit/exec, or the shell crashed.
			// Closing the protocol input lets os/exec's stdin copier finish,
			// which cmd.Wait requires before it can return.
			_ = s.stdin.Close()
			<-s.done
			if s.outcome != nil {
				code = s.outcome.ExitCode
			}
			notes = append(notes, "persistent shell exited after this command; the next command starts a new session")
		}
	case <-s.done:
		_ = s.stdin.Close()
		<-s.marker
		if s.outcome != nil {
			code = s.outcome.ExitCode
		}
		notes = append(notes, "persistent shell exited after this command; the next command starts a new session")
	case <-timer:
		reason = model.TermTimeout
		notes = append(notes, "session command timed out; the persistent shell was killed and will be restarted")
		s.close()
	case <-ctx.Done():
		reason = model.TermCanceled
		notes = append(notes, "session command canceled; the persistent shell was killed and will be restarted")
		s.close()
	}
	duration := time.Since(started)

	report := attribution.Report{Status: attribution.StatusUnavailable}
	if monitor != nil {
		if reason == model.TermExited {
			report = monitor.Stop()
		} else {
			monitor.Stop()
		}
	}

	limit := req.Limits.MaxOutput
	if limit <= 0 {
		limit = t.runner.opts.MaxOutput
	}
	if limit <= 0 {
		limit = 1 << 20
	}
	stdout, truncOut, _ := readLimitedFile(outPath, limit)
	stderr, truncErr, _ := readLimitedFile(errPath, limit)
	if shellErr := s.stderr.String(); shellErr != "" {
		if len(stderr) > 0 {
			stderr = append(stderr, '\n')
		}
		stderr = append(stderr, shellErr...)
	}
	for _, note := range notes {
		if len(stderr) > 0 {
			stderr = append(stderr, '\n')
		}
		stderr = append(stderr, note...)
	}

	outcome := &exec.Outcome{
		ExitCode:        code,
		Reason:          reason,
		Stdout:          stdout,
		Stderr:          stderr,
		TruncatedStdout: truncOut,
		TruncatedStderr: truncErr,
		Duration:        duration,
		PID:             s.proc.PID(),
	}

	cp := *s.start
	cp.requestCommand = req.Command
	cp.requestArgv = append([]string{}, req.Argv...)
	cp.tag = tag
	if len(req.Limits.nonZero()) > 0 {
		cp.degradations = append(cp.degradations, model.Degradation{
			Code:      "session-limits-unsupported",
			Dimension: "limits",
			Reason:    "resource limits apply to a session shell as a whole and were not applied to this command",
			Severity:  model.SeverityWarn,
		})
	}
	if cp.ir.Mode != model.ModeNone {
		cp.degradations = append(cp.degradations, model.Degradation{
			Code:      "session-deny-stale",
			Dimension: "deny",
			Reason:    "the forced deny set is resolved when the session starts; nested repositories created later are not covered",
			Severity:  model.SeverityWarn,
		})
	}
	confined := *cp.confined
	if cp.ir.Mode != model.ModeNone {
		confined.Gaps = appendUnique(confined.Gaps, "session-deny-stale")
	}
	if confined.Enforcement == model.EnforcementFull {
		confined.Enforcement = model.EnforcementPartial
	}
	cp.confined = &confined

	res := cp.result(outcome, t.handle.ID(), report)
	if res.Denied && len(res.Violations) == 0 && monitor != nil {
		res.Violations = monitor.Recover(cp.sensitivePaths())
	}
	if req.Stdout != nil {
		_, _ = req.Stdout.Write(stdout)
	}
	if req.Stderr != nil {
		_, _ = req.Stderr.Write(stderr)
	}
	return res, nil
}

func (s *sessionShell) commandBody(t *Task, req Request) (string, error) {
	var b strings.Builder
	if req.WorkDir != "" {
		canonical, err := policy.Canonical(req.WorkDir)
		if err != nil {
			return "", fmt.Errorf("session work directory: %w", err)
		}
		ir := s.start.ir
		if ir.Mode != model.ModeNone && !insideAny(canonical, append(append([]string{}, ir.WorkspaceRoots...), ir.ExtraWritable...)) {
			return "", fmt.Errorf("work directory %q is outside every workspace root and extra writable path", req.WorkDir)
		}
		b.WriteString("cd " + quotePath(canonical) + "\n")
	}
	masked := make(map[string]struct{}, len(s.start.ir.CredentialMaskEnv))
	for _, key := range s.start.ir.CredentialMaskEnv {
		masked[key] = struct{}{}
	}
	for key, value := range req.Env {
		if !validEnvName(key) {
			continue
		}
		if _, ok := masked[key]; ok {
			continue
		}
		b.WriteString("export " + key + "=" + quotePath(value) + "\n")
	}
	switch {
	case len(req.Argv) > 0:
		parts := make([]string, 0, len(req.Argv))
		for _, arg := range req.Argv {
			parts = append(parts, quotePath(arg))
		}
		b.WriteString(strings.Join(parts, " ") + "\n")
	case req.Command != "":
		b.WriteString(req.Command)
		if !strings.HasSuffix(req.Command, "\n") {
			b.WriteString("\n")
		}
	default:
		return "", errors.New("session command is empty")
	}
	return b.String(), nil
}

func (s *sessionShell) writeStdin(path string, req Request) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("create session stdin: %w", err)
	}
	if req.Stdin != nil {
		if _, err := io.Copy(file, req.Stdin); err != nil {
			file.Close()
			return fmt.Errorf("fill session stdin: %w", err)
		}
	}
	return file.Close()
}

func quotePath(value string) string {
	return "'" + strings.ReplaceAll(value, "'", `'"'"'`) + "'"
}

func validEnvName(name string) bool {
	if name == "" {
		return false
	}
	for i, r := range name {
		if r == '_' || (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (i > 0 && r >= '0' && r <= '9') {
			continue
		}
		return false
	}
	return true
}

func readLimitedFile(path string, limit int64) ([]byte, int64, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, 0, err
	}
	size := info.Size()
	if size <= limit {
		data, err := io.ReadAll(file)
		return data, 0, err
	}
	headLen := limit / 2
	tailLen := limit - headLen
	head := make([]byte, headLen)
	if _, err := io.ReadFull(file, head); err != nil {
		return nil, 0, err
	}
	tail := make([]byte, tailLen)
	if _, err := file.Seek(size-tailLen, io.SeekStart); err != nil {
		return nil, 0, err
	}
	if _, err := io.ReadFull(file, tail); err != nil {
		return nil, 0, err
	}
	return append(head, tail...), size - limit, nil
}

// syncBuffer is a thread-safe io.Writer for the session shell's stderr.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *syncBuffer) reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf.Reset()
}
