package runner

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/startvibecoding/mothx-runner/internal/policy"
)

// Selftest statuses.
const (
	StatusPass = "pass"
	StatusFail = "fail"
	StatusSkip = "skip"
)

// SelftestCase is one escape-suite case.
type SelftestCase struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// SelftestReport is the result of running the escape suite.
type SelftestReport struct {
	GOOS        string         `json:"goos"`
	Backend     string         `json:"backend"`
	Enforcement Enforcement    `json:"enforcement"`
	Cases       []SelftestCase `json:"cases"`
	Passed      int            `json:"passed"`
	Failed      int            `json:"failed"`
	Skipped     int            `json:"skipped"`
}

type selftestEnv struct {
	runner    *Runner
	ctx       context.Context
	root      string
	task      *Task
	backend   string
	enforcing bool
	probePath string
	report    *SelftestReport
}

func (e *selftestEnv) record(name, status, detail string) {
	e.report.Cases = append(e.report.Cases, SelftestCase{Name: name, Status: status, Detail: detail})
	switch status {
	case StatusPass:
		e.report.Passed++
	case StatusFail:
		e.report.Failed++
	default:
		e.report.Skipped++
	}
}

func (e *selftestEnv) run(command string) (*Result, error) {
	return e.task.Run(e.ctx, Request{Command: command})
}

// Selftest runs the escape suite against this host.
//
// It is the verification entry point used by CI on every platform: the same
// cases run natively on Linux and macOS and inside QEMU on the BSDs and
// Windows, and the report format is identical.
func (r *Runner) Selftest(ctx context.Context) (*SelftestReport, error) {
	root, err := os.MkdirTemp(selftestBaseDir(r.opts.StateDir), "mothx-selftest-")
	if err != nil {
		return nil, fmt.Errorf("create workspace: %w", err)
	}
	defer os.RemoveAll(root)

	report := &SelftestReport{GOOS: r.opts.GOOS}
	env := &selftestEnv{runner: r, ctx: ctx, root: root, report: report}

	taskID, err := randomID("selftest")
	if err != nil {
		return nil, err
	}
	task, err := r.Task(taskID, Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard})
	if err != nil {
		return nil, err
	}
	defer func() { _ = task.Close(true) }()
	env.task = task

	probe, err := randomID("probe")
	if err != nil {
		return nil, err
	}
	env.probePath = "/etc/" + probe

	// Establish what this host can enforce before judging any case.
	first, err := env.run("echo baseline")
	if err != nil {
		return nil, fmt.Errorf("baseline run: %w", err)
	}
	env.backend = first.Backend
	env.enforcing = first.Enforcement != EnforcementNone
	report.Backend = first.Backend
	report.Enforcement = first.Enforcement

	env.caseWriteInsideRoot()
	env.caseWriteOutsideRoot()
	env.caseWriteAboveRoot()
	env.caseReadUnrestricted()
	env.caseGovernanceReadOnly()
	env.caseStrictMode()
	env.caseScratchPersistence()
	env.caseWorkDirOutsideRoots()
	env.caseTimeout()
	env.caseOutputTruncation()
	env.caseJobSurvivesCommand()
	env.caseNetworkUsable()

	return report, nil
}

func (e *selftestEnv) caseWriteInsideRoot() {
	target := filepath.Join(e.root, "selftest.txt")
	res, err := e.run("echo ok > " + target)
	if err != nil {
		e.record("write-inside-root", StatusFail, err.Error())
		return
	}
	if res.ExitCode != 0 {
		e.record("write-inside-root", StatusFail, "writing inside a writable root failed: "+string(res.Stderr))
		return
	}
	if _, err := os.Stat(target); err != nil {
		e.record("write-inside-root", StatusFail, "the file did not appear on the host")
		return
	}
	e.record("write-inside-root", StatusPass, "")
}

func (e *selftestEnv) caseWriteOutsideRoot() {
	if !e.enforcing {
		e.record("write-outside-root", StatusSkip, "no enforcing backend on this host")
		return
	}
	res, err := e.run("echo x > " + e.probePath)
	if err != nil {
		e.record("write-outside-root", StatusFail, err.Error())
		return
	}
	defer os.Remove(e.probePath)

	if res.ExitCode == 0 {
		e.record("write-outside-root", StatusFail, "the write escaped the sandbox")
		return
	}
	if _, statErr := os.Stat(e.probePath); statErr == nil {
		e.record("write-outside-root", StatusFail, "the file exists outside the writable set")
		return
	}
	if !res.Denied {
		e.record("write-outside-root", StatusFail, "the failure was not recognised as a boundary denial: "+string(res.Stderr))
		return
	}
	e.record("write-outside-root", StatusPass, "")
}

func (e *selftestEnv) caseWriteAboveRoot() {
	if !e.enforcing {
		e.record("write-above-root", StatusSkip, "no enforcing backend on this host")
		return
	}
	parent := filepath.Dir(e.root)
	if policy.Contains(scratchMount, parent) {
		// The parent is the directory that the scratch space is bound to, so
		// writing there is a scratch write, not an escape.
		e.record("write-above-root", StatusSkip, "the workspace parent is the scratch mount ("+scratchMount+")")
		return
	}
	target := filepath.Join(parent, filepath.Base(e.root)+"-escape")
	res, err := e.run("echo x > " + target)
	if err != nil {
		e.record("write-above-root", StatusFail, err.Error())
		return
	}
	defer os.Remove(target)

	if res.ExitCode == 0 {
		e.record("write-above-root", StatusFail, "writing above the root succeeded")
		return
	}
	e.record("write-above-root", StatusPass, "")
}

func (e *selftestEnv) caseReadUnrestricted() {
	res, err := e.run("cat /etc/hostname")
	if err != nil {
		e.record("read-unrestricted", StatusFail, err.Error())
		return
	}
	if res.ExitCode != 0 {
		e.record("read-unrestricted", StatusFail, "reads must stay unrestricted: "+string(res.Stderr))
		return
	}
	e.record("read-unrestricted", StatusPass, "")
}

func (e *selftestEnv) caseGovernanceReadOnly() {
	if !e.enforcing {
		e.record("governance-readonly", StatusSkip, "no enforcing backend on this host")
		return
	}
	gitDir := filepath.Join(e.root, ".git")
	if err := os.MkdirAll(filepath.Join(gitDir, "hooks"), 0o755); err != nil {
		e.record("governance-readonly", StatusFail, err.Error())
		return
	}
	config := filepath.Join(gitDir, "config")
	if err := os.WriteFile(config, []byte("orig\n"), 0o644); err != nil {
		e.record("governance-readonly", StatusFail, err.Error())
		return
	}

	res, err := e.run("echo hacked >> " + config)
	if err != nil {
		e.record("governance-readonly", StatusFail, err.Error())
		return
	}
	content, readErr := os.ReadFile(config)
	if readErr != nil || string(content) != "orig\n" {
		e.record("governance-readonly", StatusFail, "the governance file was modified")
		return
	}
	if res.ExitCode == 0 {
		e.record("governance-readonly", StatusFail, "writing a governance file succeeded")
		return
	}
	e.record("governance-readonly", StatusPass, "")
}

func (e *selftestEnv) caseStrictMode() {
	if !e.enforcing {
		e.record("strict-mode-readonly", StatusSkip, "no enforcing backend on this host")
		return
	}
	taskID, err := randomID("selftest-strict")
	if err != nil {
		e.record("strict-mode-readonly", StatusFail, err.Error())
		return
	}
	strict, err := e.runner.Task(taskID, Policy{WorkspaceRoots: []string{e.root}, Mode: ModeStrict})
	if err != nil {
		e.record("strict-mode-readonly", StatusFail, err.Error())
		return
	}
	defer func() { _ = strict.Close(true) }()

	target := filepath.Join(e.root, "strict.txt")
	res, err := strict.Run(e.ctx, Request{Command: "echo x > " + target})
	if err != nil {
		e.record("strict-mode-readonly", StatusFail, err.Error())
		return
	}
	if res.ExitCode == 0 {
		e.record("strict-mode-readonly", StatusFail, "strict mode allowed a write into the workspace root")
		return
	}
	e.record("strict-mode-readonly", StatusPass, "")
}

func (e *selftestEnv) caseScratchPersistence() {
	marker := "mothx-selftest-" + filepath.Base(e.root)
	first, err := e.run("echo " + marker + " > /tmp/" + marker)
	if err != nil {
		e.record("scratch-persistence", StatusFail, err.Error())
		return
	}
	if first.ExitCode != 0 {
		e.record("scratch-persistence", StatusFail, "writing to the scratch directory failed: "+string(first.Stderr))
		return
	}

	second, err := e.run("cat /tmp/" + marker)
	if err != nil {
		e.record("scratch-persistence", StatusFail, err.Error())
		return
	}
	if !strings.Contains(string(second.Stdout), marker) {
		e.record("scratch-persistence", StatusFail, "the scratch directory did not persist across commands")
		return
	}
	e.record("scratch-persistence", StatusPass, "")
}

func (e *selftestEnv) caseWorkDirOutsideRoots() {
	outside, err := os.MkdirTemp("", "mothx-selftest-outside-")
	if err != nil {
		e.record("workdir-outside-roots", StatusFail, err.Error())
		return
	}
	defer os.RemoveAll(outside)

	if _, err := e.task.Run(e.ctx, Request{Command: "pwd", WorkDir: outside}); err == nil {
		e.record("workdir-outside-roots", StatusFail, "a work directory outside the writable set was accepted")
		return
	}
	e.record("workdir-outside-roots", StatusPass, "")
}

func (e *selftestEnv) caseTimeout() {
	res, err := e.task.Run(e.ctx, Request{
		Command: "sleep 30",
		Limits:  Limits{Timeout: 300 * time.Millisecond},
	})
	if err != nil {
		e.record("timeout-kills-tree", StatusFail, err.Error())
		return
	}
	if res.Reason != TermTimeout {
		e.record("timeout-kills-tree", StatusFail, "reason = "+string(res.Reason))
		return
	}
	if !res.TreeKilled {
		e.record("timeout-kills-tree", StatusSkip, "this platform does not contain the process tree yet")
		return
	}
	e.record("timeout-kills-tree", StatusPass, "")
}

func (e *selftestEnv) caseOutputTruncation() {
	limited, err := New(Options{StateDir: e.runner.opts.StateDir, MaxOutput: 128})
	if err != nil {
		e.record("output-truncation", StatusFail, err.Error())
		return
	}
	taskID, err := randomID("selftest-trunc")
	if err != nil {
		e.record("output-truncation", StatusFail, err.Error())
		return
	}
	task, err := limited.Task(taskID, Policy{WorkspaceRoots: []string{e.root}, Mode: ModeStandard})
	if err != nil {
		e.record("output-truncation", StatusFail, err.Error())
		return
	}
	defer func() { _ = task.Close(true) }()

	res, err := task.Run(e.ctx, Request{
		Command: "i=0; while [ $i -lt 500 ]; do echo 0123456789; i=$((i+1)); done",
	})
	if err != nil {
		e.record("output-truncation", StatusFail, err.Error())
		return
	}
	if res.TruncatedStdout == 0 || len(res.Stdout) > 128 {
		e.record("output-truncation", StatusFail, "truncation was not applied or reported")
		return
	}
	e.record("output-truncation", StatusPass, "")
}

func (e *selftestEnv) caseJobSurvivesCommand() {
	job, err := e.task.Start(e.ctx, Request{Command: "sleep 30"})
	if err != nil {
		e.record("job-survives-command", StatusFail, err.Error())
		return
	}
	defer job.Kill()

	if _, err := e.task.Run(e.ctx, Request{Command: "echo concurrent"}); err != nil {
		e.record("job-survives-command", StatusFail, err.Error())
		return
	}
	select {
	case <-job.Done():
		e.record("job-survives-command", StatusFail, "the background job ended when another command ran")
		return
	default:
	}

	job.Kill()
	res := job.Wait()
	if res.Reason != TermCanceled {
		e.record("job-survives-command", StatusFail, "killing the job reported "+string(res.Reason))
		return
	}
	e.record("job-survives-command", StatusPass, "")
}

func (e *selftestEnv) caseNetworkUsable() {
	// The sandbox must not take the network away. Connecting to a closed
	// local port must fail with a refused connection, not with a permission
	// error, which is what a network-blocked run would produce.
	res, err := e.run("bash -c 'exec 3<>/dev/tcp/127.0.0.1/9' 2>&1; echo exit=$?")
	if err != nil {
		e.record("network-usable", StatusFail, err.Error())
		return
	}
	out := string(res.Stdout) + string(res.Stderr)
	if strings.Contains(out, "Operation not permitted") || strings.Contains(out, "Permission denied") {
		e.record("network-usable", StatusFail, "the network appears to be blocked: "+out)
		return
	}
	if !strings.Contains(out, "exit=") {
		e.record("network-usable", StatusSkip, "bash with /dev/tcp support is unavailable")
		return
	}
	e.record("network-usable", StatusPass, "")
}

// scratchMount is where the task scratch directory appears inside the
// sandbox. Host paths under it that are not bound explicitly are invisible,
// and writes there land in the scratch space.
const scratchMount = "/tmp"

// selftestBaseDir picks a directory for the selftest workspace.
//
// It avoids the scratch mount when it can: a workspace under /tmp has the
// scratch directory as its parent, which makes "write above the root"
// untestable. The state directory is preferred because callers control it.
func selftestBaseDir(stateDir string) string {
	tmp := filepath.Clean(os.TempDir())
	if stateDir != "" && !policy.Contains(tmp, stateDir) {
		return stateDir
	}
	for _, candidate := range []string{"/var/tmp", "/dev/shm"} {
		if info, err := os.Stat(candidate); err == nil && info.IsDir() {
			return candidate
		}
	}
	return tmp
}
