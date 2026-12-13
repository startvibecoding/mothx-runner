package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// RunRequest is the JSON body of POST /v1/run.
type RunRequest struct {
	Task           string   `json:"task"`
	Args           []string `json:"args,omitempty"`
	TimeoutSeconds int      `json:"timeoutSeconds,omitempty"`
	Cwd            string   `json:"cwd,omitempty"`
}

// RunResult is the JSON response of POST /v1/run.
//
// ExitCode is the task's own exit code, not the tasker's. Error is set when the
// task could not be started at all (missing executable, deadline, cancelled
// context). Steps is only populated for the suite task.
type RunResult struct {
	Task       string      `json:"task"`
	Argv       []string    `json:"argv,omitempty"`
	Cwd        string      `json:"cwd,omitempty"`
	ExitCode   int         `json:"exitCode"`
	Stdout     string      `json:"stdout"`
	Stderr     string      `json:"stderr"`
	DurationMS int64       `json:"durationMs"`
	Truncated  bool        `json:"truncated,omitempty"`
	Error      string      `json:"error,omitempty"`
	StartedAt  string      `json:"startedAt,omitempty"`
	Steps      []RunResult `json:"steps,omitempty"`
}

type tasksResponse struct {
	Tasks     []string `json:"tasks"`
	AllowExec bool     `json:"allowExec"`
	Runner    string   `json:"runner"`
	Source    string   `json:"source,omitempty"`
	Workdir   string   `json:"workdir"`
}

type uploadResponse struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// taskPlan is the resolved form of a request: either an argv to execute, an
// inline result, or the suite pseudo-task.
type taskPlan struct {
	argv   []string
	cwd    string
	inline *RunResult
	suite  bool
}

func taskNames() []string {
	return []string{"build", "doctor", "exec", "gotest", "ping", "selftest", "suite", "version", "vet"}
}

func (s *server) runnerPath() string {
	if s.cfg.Runner != "" {
		return s.cfg.Runner
	}
	name := "mothx-runner"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	candidate := filepath.Join(s.cfg.Workdir, "bin", name)
	if _, err := os.Stat(candidate); err == nil {
		return candidate
	}
	return name
}

func (s *server) cwdFor(p string) (string, *apiError) {
	base := s.cfg.Workdir
	if p == "" {
		return base, nil
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(base, p)
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", apiErr(http.StatusBadRequest, "invalid cwd: %v", err)
	}
	if !within(base, abs) {
		return "", apiErr(http.StatusBadRequest, "cwd %q is outside the workdir", p)
	}
	return abs, nil
}

func (s *server) plan(req RunRequest) (*taskPlan, *apiError) {
	if strings.TrimSpace(req.Task) == "" {
		return nil, apiErr(http.StatusBadRequest, "task is required")
	}

	switch req.Task {
	case "ping":
		if len(req.Args) != 0 {
			return nil, apiErr(http.StatusBadRequest, "ping takes no arguments")
		}
		return &taskPlan{inline: &RunResult{
			Task:      "ping",
			ExitCode:  0,
			Stdout:    "pong\n",
			StartedAt: time.Now().UTC().Format(time.RFC3339Nano),
		}}, nil

	case "doctor", "selftest", "version":
		if len(req.Args) != 0 {
			return nil, apiErr(http.StatusBadRequest, "%s takes no arguments", req.Task)
		}
		argv := []string{s.runnerPath(), req.Task}
		if req.Task != "version" {
			argv = append(argv, "--format", "json")
			// The Windows backend needs the shim helper, and selftest/doctor
			// are usually invoked through an absolute path that is not on PATH.
			// Passing the same binary as --helper makes the shim resolvable.
			argv = append(argv, "--helper", s.runnerPath())
		}
		return &taskPlan{argv: argv, cwd: s.cfg.Workdir}, nil

	case "gotest", "build", "vet":
		if s.cfg.Source == "" {
			return nil, apiErr(http.StatusBadRequest, "task %q needs --source pointing at a Go checkout", req.Task)
		}
		goCmd := req.Task
		if goCmd == "gotest" {
			goCmd = "test"
		}
		argv := []string{"go", goCmd}
		if len(req.Args) > 0 {
			argv = append(argv, req.Args...)
		} else {
			argv = append(argv, "./...")
		}
		return &taskPlan{argv: argv, cwd: s.cfg.Source}, nil

	case "suite":
		if len(req.Args) != 0 {
			return nil, apiErr(http.StatusBadRequest, "suite takes no arguments")
		}
		return &taskPlan{suite: true}, nil

	case "exec":
		if !s.cfg.AllowExec {
			return nil, apiErr(http.StatusForbidden, "exec task is disabled; start the server with --allow-exec")
		}
		if len(req.Args) == 0 {
			return nil, apiErr(http.StatusBadRequest, "exec needs args")
		}
		if strings.TrimSpace(req.Args[0]) == "" {
			return nil, apiErr(http.StatusBadRequest, "exec argv[0] must not be empty")
		}
		cwd, aerr := s.cwdFor(req.Cwd)
		if aerr != nil {
			return nil, aerr
		}
		return &taskPlan{argv: append([]string(nil), req.Args...), cwd: cwd}, nil

	default:
		return nil, apiErr(http.StatusNotFound, "unknown task %q", req.Task)
	}
}

func (s *server) executeOne(ctx context.Context, req RunRequest) (*RunResult, *apiError) {
	plan, aerr := s.plan(req)
	if aerr != nil {
		return nil, aerr
	}
	if plan.inline != nil {
		return plan.inline, nil
	}
	res := runProcess(ctx, plan.argv, plan.cwd, s.cfg.MaxOutputBytes)
	res.Task = req.Task
	return &res, nil
}

func (s *server) runSuite(ctx context.Context, timeout time.Duration) *RunResult {
	start := time.Now()
	res := &RunResult{
		Task:      "suite",
		StartedAt: start.UTC().Format(time.RFC3339Nano),
	}
	var summary strings.Builder
	fmt.Fprintf(&summary, "mothx-tasker suite on %s/%s (timeout %s)\n", runtime.GOOS, runtime.GOARCH, timeout)

	steps := []RunRequest{{Task: "doctor"}, {Task: "selftest"}}
	switch {
	case s.cfg.Source == "":
		fmt.Fprintln(&summary, "==> gotest skipped: --source not configured")
	default:
		if _, err := os.Stat(filepath.Join(s.cfg.Source, "go.mod")); err == nil {
			steps = append(steps, RunRequest{Task: "gotest"})
		} else {
			fmt.Fprintf(&summary, "==> gotest skipped: %s/go.mod not found\n", s.cfg.Source)
		}
	}

	for _, step := range steps {
		stepRes, aerr := s.executeOne(ctx, step)
		if aerr != nil {
			r := RunResult{
				Task:      step.Task,
				ExitCode:  -1,
				Error:     aerr.Error(),
				StartedAt: time.Now().UTC().Format(time.RFC3339Nano),
			}
			res.Steps = append(res.Steps, r)
			fmt.Fprintf(&summary, "==> %s failed to start: %s\n", step.Task, aerr.Error())
			if res.ExitCode == 0 {
				res.ExitCode = -1
			}
			if res.Error == "" {
				res.Error = aerr.Error()
			}
			continue
		}
		res.Steps = append(res.Steps, *stepRes)
		fmt.Fprintf(&summary, "==> %s exit=%d duration=%dms%s\n", step.Task, stepRes.ExitCode, stepRes.DurationMS, stepSuffix(stepRes))
		if stepRes.Error != "" && res.Error == "" {
			res.Error = stepRes.Error
		}
		if res.ExitCode == 0 && stepRes.ExitCode != 0 {
			res.ExitCode = stepRes.ExitCode
		}
	}

	res.Stdout = summary.String()
	res.DurationMS = time.Since(start).Milliseconds()
	return res
}

func stepSuffix(r *RunResult) string {
	switch {
	case r.Error != "":
		return " error=" + r.Error
	case r.Truncated:
		return " truncated"
	default:
		return ""
	}
}

func runProcess(ctx context.Context, argv []string, cwd string, maxOutput int64) RunResult {
	start := time.Now()
	res := RunResult{
		Argv:      append([]string(nil), argv...),
		Cwd:       cwd,
		StartedAt: start.UTC().Format(time.RFC3339Nano),
	}

	stdout := &cappedBuffer{limit: maxOutput}
	stderr := &cappedBuffer{limit: maxOutput}

	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Dir = cwd
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()

	res.DurationMS = time.Since(start).Milliseconds()
	res.Stdout = stdout.String()
	res.Stderr = stderr.String()
	res.Truncated = stdout.truncated || stderr.truncated

	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
		} else {
			res.ExitCode = -1
			res.Error = err.Error()
		}
	}
	if ctx.Err() == context.DeadlineExceeded {
		res.ExitCode = -1
		res.Error = "task timed out"
	}
	return res
}

func within(base, target string) bool {
	absBase, err := filepath.Abs(base)
	if err != nil {
		return false
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(absBase, absTarget)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)))
}

// validateFileName enforces a single, plain file name. It rejects path
// separators, drive/stream colons, Windows-reserved device names, and other
// characters Windows would reinterpret. Uploads always land in <workdir>/bin.
func validateFileName(name string) error {
	if name == "" {
		return errors.New("filename is required (X-Mothx-Filename or ?name=)")
	}
	if len(name) > 255 {
		return errors.New("filename is too long")
	}
	if strings.ContainsRune(name, 0) {
		return errors.New("filename must not contain NUL")
	}
	if strings.ContainsAny(name, `/\:*?"<>|`) {
		return errors.New("filename must not contain path separators or Windows-reserved characters")
	}
	if name == "." || name == ".." {
		return errors.New(`filename must not be "." or ".."`)
	}
	if strings.HasSuffix(name, ".") || strings.HasSuffix(name, " ") {
		return errors.New("filename must not end with a dot or space")
	}
	base := name
	if i := strings.IndexByte(base, '.'); i >= 0 {
		base = base[:i]
	}
	if isReservedWindowsName(strings.ToUpper(base)) {
		return errors.New("filename is a reserved Windows device name")
	}
	return nil
}

func isReservedWindowsName(base string) bool {
	switch base {
	case "CON", "PRN", "AUX", "NUL":
		return true
	}
	if len(base) == 4 && (strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT")) {
		return base[3] >= '1' && base[3] <= '9'
	}
	return false
}
