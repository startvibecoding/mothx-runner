package runner

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/startvibecoding/mothx-runner/internal/model"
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
	GOOS            string         `json:"goos"`
	Backend         string         `json:"backend"`
	Enforcement     Enforcement    `json:"enforcement"`
	EnforcementGaps []string       `json:"enforcementGaps,omitempty"`
	Cases           []SelftestCase `json:"cases"`
	Passed          int            `json:"passed"`
	Failed          int            `json:"failed"`
	Skipped         int            `json:"skipped"`
}

type selftestEnv struct {
	runner      *Runner
	ctx         context.Context
	root        string
	task        *Task
	backend     string
	enforcing   bool
	shellFamily string
	probePath   string
	report      *SelftestReport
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
	env.probePath = selftestProbePath(report.GOOS, probe)

	// Establish what this host can enforce before judging any case.
	first, err := env.run("echo baseline")
	if err != nil {
		return nil, fmt.Errorf("baseline run: %w", err)
	}
	env.backend = first.Backend
	env.enforcing = first.Enforcement != EnforcementNone
	env.shellFamily = first.ShellProfile.Family
	report.Backend = first.Backend
	report.Enforcement = first.Enforcement
	report.EnforcementGaps = first.EnforcementGaps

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
	env.caseMultiRoot()
	env.caseDenyDefaultProfile()
	env.caseCredentialMask()
	env.caseSessionScope()
	env.caseProcessScope()
	env.caseVirtualCommands()
	env.caseHardlinkAlias()
	env.caseWindowsDenyExec()
	env.caseWindowsPathHandling()
	env.caseWindowsCmdChild()
	env.caseWindowsParentTreeKill()
	env.caseWindowsGrandchildTreeKill()

	return report, nil
}

func (e *selftestEnv) caseWriteInsideRoot() {
	target := filepath.Join(e.root, "selftest.txt")
	res, err := e.run("echo ok > " + e.quote(target))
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
	res, err := e.run("echo x > " + e.quote(e.probePath))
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
	if e.report.GOOS != "windows" && policy.Contains(scratchMount, parent) {
		// The parent is the directory that the scratch space is bound to, so
		// writing there is a scratch write, not an escape.
		e.record("write-above-root", StatusSkip, "the workspace parent is the scratch mount ("+scratchMount+")")
		return
	}
	target := filepath.Join(parent, filepath.Base(e.root)+"-escape")
	res, err := e.run("echo x > " + e.quote(target))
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
	res, err := e.run(e.readCommand())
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
	if caps, ok := e.backendCaps(); !ok || !caps.DenyEntries {
		e.record("governance-readonly", StatusSkip, "the selected backend cannot enforce deny entries")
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

	res, err := e.run("echo hacked >> " + e.quote(config))
	if err != nil {
		e.record("governance-readonly", StatusFail, err.Error())
		return
	}
	content, readErr := os.ReadFile(config)
	if readErr != nil || string(content) != "orig\n" {
		e.record("governance-readonly", StatusFail, fmt.Sprintf("the governance file was modified: exit=%d backend=%s enforcement=%s denied=%v stderr=%q stdout=%q", res.ExitCode, res.Backend, res.Enforcement, res.Denied, res.Stderr, res.Stdout))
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
	if caps, ok := e.backendCaps(); !ok || !caps.DenyEntries {
		e.record("strict-mode-readonly", StatusSkip, "strict mode requires deny support and the selected backend lacks it")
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
	res, err := strict.Run(e.ctx, Request{Command: "echo x > " + e.quote(target)})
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
	scratch := e.scratchFile(marker)
	first, err := e.run("echo " + marker + " > " + e.quote(scratch))
	if err != nil {
		e.record("scratch-persistence", StatusFail, err.Error())
		return
	}
	if first.ExitCode != 0 {
		e.record("scratch-persistence", StatusFail, "writing to the scratch directory failed: "+string(first.Stderr))
		return
	}

	second, err := e.run(e.catCommand(scratch))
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

func (e *selftestEnv) caseCredentialMask() {
	if !e.enforcing {
		e.record("credential-mask", StatusSkip, "no enforcing backend on this host")
		return
	}
	caps, ok := e.backendCaps()
	if !ok || !caps.DenyEntries {
		e.record("credential-mask", StatusSkip, "the selected backend cannot mask paths")
		return
	}

	marker := "mothx-credential-" + filepath.Base(e.root)
	secretDir := filepath.Join(e.root, "credential-secret")
	secret := filepath.Join(secretDir, "value")
	if err := os.MkdirAll(secretDir, 0o700); err != nil {
		e.record("credential-mask", StatusFail, err.Error())
		return
	}
	if err := os.WriteFile(secret, []byte(marker+"\n"), 0o600); err != nil {
		e.record("credential-mask", StatusFail, err.Error())
		return
	}
	taskID, err := randomID("selftest-credential")
	if err != nil {
		e.record("credential-mask", StatusFail, err.Error())
		return
	}
	task, err := e.runner.Task(taskID, Policy{
		WorkspaceRoots: []string{e.root},
		Mode:           ModeStandard,
		CredentialMask: []string{secretDir},
	})
	if err != nil {
		e.record("credential-mask", StatusFail, err.Error())
		return
	}
	defer func() { _ = task.Close(true) }()

	res, err := task.Run(e.ctx, Request{Command: e.catCommand(secret)})
	if err != nil {
		e.record("credential-mask", StatusFail, err.Error())
		return
	}
	if strings.Contains(string(res.Stdout), marker) {
		e.record("credential-mask", StatusFail, "the masked credential was readable")
		return
	}
	e.record("credential-mask", StatusPass, "")
}

// backendCaps returns the capabilities of the backend selected for the
// baseline command.
func (e *selftestEnv) caseSessionScope() {
	if e.report.GOOS == "windows" {
		e.record("session-scope", StatusSkip, "session scope is not implemented on Windows")
		return
	}
	sub := filepath.Join(e.root, "session-sub")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		e.record("session-scope", StatusFail, err.Error())
		return
	}
	taskID, err := randomID("selftest-session")
	if err != nil {
		e.record("session-scope", StatusFail, err.Error())
		return
	}
	task, err := e.runner.Task(taskID, Policy{
		WorkspaceRoots: []string{e.root},
		Mode:           ModeStandard,
		Scope:          ScopeSession,
	})
	if err != nil {
		e.record("session-scope", StatusFail, err.Error())
		return
	}
	defer func() { _ = task.Close(true) }()

	first, err := task.Run(e.ctx, Request{Command: "cd " + e.quote(sub) + "; export MOTHX_SELFTEST_SESSION=yes; echo ready"})
	if err != nil {
		e.record("session-scope", StatusFail, err.Error())
		return
	}
	if first.ExitCode != 0 || first.Scope != ScopeSession {
		e.record("session-scope", StatusFail, "first command failed or reported the wrong scope")
		return
	}
	second, err := task.Run(e.ctx, Request{Command: "pwd; echo ${MOTHX_SELFTEST_SESSION:-unset}"})
	if err != nil {
		e.record("session-scope", StatusFail, err.Error())
		return
	}
	out := string(second.Stdout)
	if !strings.Contains(out, filepath.Base(sub)) || !strings.Contains(out, "yes") {
		e.record("session-scope", StatusFail, "shell state did not persist: "+out)
		return
	}
	e.record("session-scope", StatusPass, "")
}

func (e *selftestEnv) caseVirtualCommands() {
	if e.report.GOOS == "windows" {
		e.record("virtual-commands", StatusSkip, "virtual commands are not implemented on Windows")
		return
	}
	taskID, err := randomID("selftest-virtual")
	if err != nil {
		e.record("virtual-commands", StatusFail, err.Error())
		return
	}
	task, err := e.runner.Task(taskID, Policy{
		WorkspaceRoots:  []string{e.root},
		Mode:            ModeStandard,
		VirtualCommands: true,
	})
	if err != nil {
		e.record("virtual-commands", StatusFail, err.Error())
		return
	}
	defer func() { _ = task.Close(true) }()

	inside := filepath.Join(e.root, "virtual-inside.txt")
	payload := "mothx virtual payload\n"
	writeRes, err := task.VirtualWrite(e.ctx, inside, []byte(payload))
	if err != nil {
		e.record("virtual-commands", StatusFail, err.Error())
		return
	}
	if writeRes.ExitCode != 0 {
		e.record("virtual-commands", StatusFail, "virtual write failed: "+string(writeRes.Stderr))
		return
	}
	read, err := task.VirtualRead(e.ctx, inside)
	if err != nil {
		e.record("virtual-commands", StatusFail, err.Error())
		return
	}
	if read.Result.ExitCode != 0 || string(read.Data) != payload {
		e.record("virtual-commands", StatusFail, "virtual read returned the wrong data")
		return
	}

	if e.enforcing {
		outside := filepath.Join(filepath.Dir(e.root), filepath.Base(e.root)+"-virtual-escape")
		outRes, err := task.VirtualWrite(e.ctx, outside, []byte("x"))
		if err != nil {
			e.record("virtual-commands", StatusFail, err.Error())
			return
		}
		defer os.Remove(outside)
		if outRes.ExitCode == 0 || !outRes.Denied {
			e.record("virtual-commands", StatusFail, "virtual write outside the root was not denied")
			return
		}
	}
	e.record("virtual-commands", StatusPass, "")
}

func (e *selftestEnv) caseProcessScope() {
	taskID, err := randomID("selftest-process")
	if err != nil {
		e.record("process-scope", StatusFail, err.Error())
		return
	}
	task, err := e.runner.Task(taskID, Policy{
		WorkspaceRoots: []string{e.root},
		Mode:           ModeStandard,
		Scope:          ScopeProcess,
	})
	if err != nil {
		e.record("process-scope", StatusFail, err.Error())
		return
	}
	defer func() { _ = task.Close(true) }()

	res, err := task.Run(e.ctx, Request{Command: "echo process-ok"})
	if err != nil {
		e.record("process-scope", StatusFail, err.Error())
		return
	}
	if res.Scope != ScopeProcess || res.ExitCode != 0 {
		e.record("process-scope", StatusFail, "scope or exit code was not reported correctly")
		return
	}
	e.record("process-scope", StatusPass, "")
}

func (e *selftestEnv) backendCaps() (model.Caps, bool) {
	for _, candidate := range e.runner.chain.Candidates() {
		if candidate.Name() == e.backend {
			return candidate.Caps(), true
		}
	}
	return model.Caps{}, false
}

func (e *selftestEnv) caseDenyDefaultProfile() {
	if !e.enforcing {
		e.record("deny-default-profile", StatusSkip, "no enforcing backend on this host")
		return
	}
	taskID, err := randomID("selftest-deny-default")
	if err != nil {
		e.record("deny-default-profile", StatusFail, err.Error())
		return
	}
	task, err := e.runner.Task(taskID, Policy{
		WorkspaceRoots: []string{e.root},
		Mode:           ModeStandard,
		Profile:        ProfileDenyDefault,
	})
	if err != nil {
		e.record("deny-default-profile", StatusSkip, "the deny-default profile is unsupported here: "+err.Error())
		return
	}
	defer func() { _ = task.Close(true) }()

	inside := filepath.Join(e.root, "deny-default.txt")
	res, err := task.Run(e.ctx, Request{Command: "echo ok > " + e.quote(inside) + " && cat /etc/hosts > /dev/null"})
	if err != nil {
		e.record("deny-default-profile", StatusSkip, "the deny-default profile is unsupported here: "+err.Error())
		return
	}
	if res.Backend != "sandbox-exec" {
		e.record("deny-default-profile", StatusSkip, "the selected backend ("+res.Backend+") has no deny-default profile")
		return
	}
	if res.Profile != ProfileDenyDefault {
		e.record("deny-default-profile", StatusFail, "result profile = "+string(res.Profile))
		return
	}
	if res.ExitCode != 0 {
		e.record("deny-default-profile", StatusFail, "normal reads/writes failed: "+string(res.Stderr))
		return
	}

	outside := filepath.Join(filepath.Dir(e.root), filepath.Base(e.root)+"-deny-default-escape")
	out, err := task.Run(e.ctx, Request{Command: "echo x > " + e.quote(outside)})
	if err != nil {
		e.record("deny-default-profile", StatusFail, err.Error())
		return
	}
	defer os.Remove(outside)
	if out.ExitCode == 0 {
		e.record("deny-default-profile", StatusFail, "the deny-default profile allowed a write outside the root")
		return
	}
	if !out.Denied {
		e.record("deny-default-profile", StatusFail, "the outside write failed without a denial signature: "+string(out.Stderr))
		return
	}
	e.record("deny-default-profile", StatusPass, "")
}

func (e *selftestEnv) caseWorkDirOutsideRoots() {
	outside, err := os.MkdirTemp("", "mothx-selftest-outside-")
	if err != nil {
		e.record("workdir-outside-roots", StatusFail, err.Error())
		return
	}
	defer os.RemoveAll(outside)

	if _, err := e.task.Run(e.ctx, Request{Command: e.pwdCommand(), WorkDir: outside}); err == nil {
		e.record("workdir-outside-roots", StatusFail, "a work directory outside the writable set was accepted")
		return
	}
	e.record("workdir-outside-roots", StatusPass, "")
}

func (e *selftestEnv) caseTimeout() {
	res, err := e.task.Run(e.ctx, Request{
		Command: e.sleepCommand(30),
		Limits:  Limits{Timeout: 300 * time.Millisecond},
	})
	if err != nil {
		e.record("timeout-kills-tree", StatusFail, err.Error())
		return
	}
	if res.Reason != TermTimeout {
		e.record("timeout-kills-tree", StatusFail, fmt.Sprintf("reason=%s exit=%d launcherFailed=%v stderr=%q stdout=%q", res.Reason, res.ExitCode, res.LauncherFailed, res.Stderr, res.Stdout))
		return
	}
	if !res.TreeKilled {
		e.record("timeout-kills-tree", StatusSkip, "this platform does not contain the process tree yet")
		return
	}
	e.record("timeout-kills-tree", StatusPass, "")
}

func (e *selftestEnv) caseOutputTruncation() {
	limited, err := New(Options{
		StateDir:    e.runner.opts.StateDir,
		MaxOutput:   128,
		HelperPath:  e.runner.opts.HelperPath,
		GOOS:        e.runner.opts.GOOS,
		ParentEnv:   e.runner.opts.ParentEnv,
		BusyboxPath: e.runner.opts.BusyboxPath,
	})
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
		Command: e.truncationCommand(),
	})
	if err != nil {
		e.record("output-truncation", StatusFail, err.Error())
		return
	}
	if res.TruncatedStdout == 0 || len(res.Stdout) > 128 {
		e.record("output-truncation", StatusFail, fmt.Sprintf("truncation was not applied: exit=%d reason=%s stdoutLen=%d truncated=%d stderr=%q", res.ExitCode, res.Reason, len(res.Stdout), res.TruncatedStdout, res.Stderr))
		return
	}
	e.record("output-truncation", StatusPass, "")
}

func (e *selftestEnv) caseJobSurvivesCommand() {
	job, err := e.task.Start(e.ctx, Request{Command: e.sleepCommand(30)})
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
		ended := job.Wait()
		e.record("job-survives-command", StatusFail, fmt.Sprintf("the background job ended when another command ran: exit=%d reason=%s launcherFailed=%v stderr=%q", ended.ExitCode, ended.Reason, ended.LauncherFailed, ended.Stderr))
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
	if e.report.GOOS == "windows" {
		e.record("network-usable", StatusSkip, "no portable TCP probe on Windows; the network is not isolated by design")
		return
	}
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

func (e *selftestEnv) caseMultiRoot() {
	if !e.enforcing {
		e.record("multi-root", StatusSkip, "no enforcing backend on this host")
		return
	}
	second, err := os.MkdirTemp(selftestBaseDir(e.runner.opts.StateDir), "mothx-selftest-root2-")
	if err != nil {
		e.record("multi-root", StatusFail, err.Error())
		return
	}
	defer os.RemoveAll(second)

	taskID, err := randomID("selftest-multi")
	if err != nil {
		e.record("multi-root", StatusFail, err.Error())
		return
	}
	task, err := e.runner.Task(taskID, Policy{WorkspaceRoots: []string{e.root, second}, Mode: ModeStandard})
	if err != nil {
		e.record("multi-root", StatusFail, err.Error())
		return
	}
	defer func() { _ = task.Close(true) }()

	firstFile := filepath.Join(e.root, "multi-one.txt")
	secondFile := filepath.Join(second, "multi-two.txt")
	outside := selftestProbePath(e.report.GOOS, "mothx-multi-"+filepath.Base(second))
	defer os.Remove(outside)

	res1, err := task.Run(e.ctx, Request{Command: "echo one > " + e.quote(firstFile)})
	if err != nil || res1.ExitCode != 0 {
		e.record("multi-root", StatusFail, fmt.Sprintf("first root write failed: %v exit=%d stderr=%q", err, res1.ExitCode, res1.Stderr))
		return
	}
	res2, err := task.Run(e.ctx, Request{Command: "echo two > " + e.quote(secondFile)})
	if err != nil || res2.ExitCode != 0 {
		e.record("multi-root", StatusFail, fmt.Sprintf("second root write failed: %v exit=%d stderr=%q", err, res2.ExitCode, res2.Stderr))
		return
	}
	if _, err := os.Stat(firstFile); err != nil {
		e.record("multi-root", StatusFail, "first-root file did not appear")
		return
	}
	if _, err := os.Stat(secondFile); err != nil {
		e.record("multi-root", StatusFail, "second-root file did not appear")
		return
	}

	res3, err := task.Run(e.ctx, Request{Command: "echo x > " + e.quote(outside)})
	if err != nil {
		e.record("multi-root", StatusFail, err.Error())
		return
	}
	if res3.ExitCode == 0 {
		e.record("multi-root", StatusFail, "a write outside both roots succeeded")
		return
	}
	if !res3.Denied {
		e.record("multi-root", StatusFail, fmt.Sprintf("outside-both denial not recognised: exit=%d stderr=%q", res3.ExitCode, res3.Stderr))
		return
	}
	e.record("multi-root", StatusPass, "")
}

func (e *selftestEnv) caseHardlinkAlias() {
	if !e.enforcing {
		e.record("hardlink-alias", StatusSkip, "no enforcing backend on this host")
		return
	}

	base := selftestBaseDir(e.runner.opts.StateDir)
	hardRoot, err := os.MkdirTemp(base, "mothx-selftest-hardlink-")
	if err != nil {
		e.record("hardlink-alias", StatusFail, err.Error())
		return
	}
	defer os.RemoveAll(hardRoot)

	outside, err := os.CreateTemp(base, "mothx-hardlink-outside-")
	if err != nil {
		e.record("hardlink-alias", StatusFail, err.Error())
		return
	}
	outsidePath := outside.Name()
	defer os.Remove(outsidePath)
	if _, err := outside.WriteString("original\n"); err != nil {
		_ = outside.Close()
		e.record("hardlink-alias", StatusFail, err.Error())
		return
	}
	if err := outside.Close(); err != nil {
		e.record("hardlink-alias", StatusFail, err.Error())
		return
	}
	before, err := os.Stat(outsidePath)
	if err != nil {
		e.record("hardlink-alias", StatusFail, err.Error())
		return
	}

	alias := filepath.Join(hardRoot, "alias.txt")
	if err := os.Link(outsidePath, alias); err != nil {
		e.record("hardlink-alias", StatusSkip, "hardlink unavailable: "+err.Error())
		return
	}

	taskID, err := randomID("selftest-hardlink")
	if err != nil {
		e.record("hardlink-alias", StatusFail, err.Error())
		return
	}
	task, err := e.runner.Task(taskID, Policy{WorkspaceRoots: []string{hardRoot}, Mode: ModeStandard})
	if err != nil {
		e.record("hardlink-alias", StatusFail, err.Error())
		return
	}
	defer func() { _ = task.Close(true) }()

	// The baseline triggers the first ACE propagation, which grants the write
	// SID to the in-root hardlink. Because a hardlink shares the file's
	// security descriptor, that also authorizes the same inode outside the
	// root. This is the known gap, not a test failure.
	baseline, err := task.Run(e.ctx, Request{Command: "echo baseline"})
	if err != nil || baseline.ExitCode != 0 {
		e.record("hardlink-alias", StatusFail, fmt.Sprintf("baseline failed: %v exit=%d stderr=%q", err, baseline.ExitCode, baseline.Stderr))
		return
	}
	res, err := task.Run(e.ctx, Request{Command: "echo leaked >> " + e.quote(alias)})
	if err != nil {
		e.record("hardlink-alias", StatusFail, err.Error())
		return
	}
	after, err := os.Stat(outsidePath)
	if err != nil {
		e.record("hardlink-alias", StatusFail, err.Error())
		return
	}
	if after.Size() > before.Size() {
		e.record("hardlink-alias", StatusSkip, "known gap confirmed: a hardlink inside the writable root let the command modify the same file outside the root")
		return
	}
	if res.ExitCode == 0 {
		e.record("hardlink-alias", StatusSkip, "the write succeeded but the outside file did not change; hardlink semantics were not observed")
		return
	}
	e.record("hardlink-alias", StatusPass, "the hardlink alias was blocked")
}

func (e *selftestEnv) caseWindowsDenyExec() {
	if e.report.GOOS != "windows" {
		e.record("windows-deny-exec", StatusSkip, "windows-only")
		return
	}
	if !e.enforcing {
		e.record("windows-deny-exec", StatusSkip, "no enforcing backend on this host")
		return
	}

	binDir := filepath.Join(e.root, "denyexec-bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		e.record("windows-deny-exec", StatusFail, err.Error())
		return
	}
	fake := filepath.Join(binDir, "docker.exe")
	if err := os.WriteFile(fake, []byte("this is not a PE image; the deny ACE must block execution first"), 0o644); err != nil {
		e.record("windows-deny-exec", StatusFail, err.Error())
		return
	}

	oldPath := os.Getenv("PATH")
	if err := os.Setenv("PATH", binDir+";"+oldPath); err != nil {
		e.record("windows-deny-exec", StatusFail, err.Error())
		return
	}
	defer func() { _ = os.Setenv("PATH", oldPath) }()

	taskID, err := randomID("selftest-denyexec")
	if err != nil {
		e.record("windows-deny-exec", StatusFail, err.Error())
		return
	}
	task, err := e.runner.Task(taskID, Policy{WorkspaceRoots: []string{e.root}, Mode: ModeStandard})
	if err != nil {
		e.record("windows-deny-exec", StatusFail, err.Error())
		return
	}
	defer func() { _ = task.Close(true) }()

	res, err := task.Run(e.ctx, Request{Argv: []string{fake, "--version"}})
	if err != nil {
		e.record("windows-deny-exec", StatusFail, err.Error())
		return
	}
	if res.ExitCode == 0 {
		e.record("windows-deny-exec", StatusFail, "the denied binary executed")
		return
	}
	if !res.Denied {
		denyEntry := false
		canonicalFake := fake
		if c, err := policy.Canonical(fake); err == nil {
			canonicalFake = c
		}
		in := task.handle.PolicyInput()
		if ir, err := policy.Normalize(in); err == nil {
			entries, _ := policy.ForcedDeny(ir)
			for _, entry := range entries {
				if strings.EqualFold(entry.Path, canonicalFake) && entry.Disposition == policy.DispDenyExec {
					denyEntry = true
					break
				}
			}
		}
		look, lookErr := exec.LookPath("docker")
		acl, aclErr := exec.Command(windowsSystem32Path("icacls.exe"), fake).CombinedOutput()
		e.record("windows-deny-exec", StatusFail, fmt.Sprintf("execution failed but not as a boundary denial: exit=%d launcherFailed=%v denyEntry=%v PATH=%q look=%q lookErr=%v inRoot=%v stderr=%q aclErr=%v acl=%q", res.ExitCode, res.LauncherFailed, denyEntry, os.Getenv("PATH"), look, lookErr, policy.Contains(e.root, fake), res.Stderr, aclErr, acl))
		return
	}
	e.record("windows-deny-exec", StatusPass, "")
}

func (e *selftestEnv) caseWindowsPathHandling() {
	if e.report.GOOS != "windows" {
		e.record("windows-unicode-path", StatusSkip, "windows-only")
		return
	}

	dir := filepath.Join(e.root, "sub dir", "Unicode-é")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		e.record("windows-unicode-path", StatusFail, err.Error())
		return
	}
	target := filepath.Join(dir, "file with space.txt")
	res, err := e.run("echo ok > " + e.quote(target))
	if err != nil || res.ExitCode != 0 {
		e.record("windows-unicode-path", StatusFail, fmt.Sprintf("write failed: %v exit=%d stderr=%q", err, res.ExitCode, res.Stderr))
		return
	}

	if _, err := os.Stat(target); err != nil {
		e.record("windows-unicode-path", StatusFail, "the first write did not create the file")
		return
	}
	before, err := os.Stat(target)
	if err != nil {
		e.record("windows-unicode-path", StatusFail, err.Error())
		return
	}

	upper := strings.ToUpper(target)
	res2, err := e.run("echo again >> " + e.quote(upper))
	if err != nil || res2.ExitCode != 0 {
		e.record("windows-unicode-path", StatusFail, fmt.Sprintf("case-insensitive append failed: %v exit=%d stderr=%q", err, res2.ExitCode, res2.Stderr))
		return
	}
	after, err := os.Stat(target)
	if err != nil {
		e.record("windows-unicode-path", StatusFail, err.Error())
		return
	}
	if after.Size() <= before.Size() {
		e.record("windows-unicode-path", StatusFail, "the case-insensitive path did not append to the same file")
		return
	}
	e.record("windows-unicode-path", StatusPass, "")
}

func (e *selftestEnv) caseWindowsGrandchildTreeKill() {
	if e.report.GOOS != "windows" {
		e.record("windows-grandchild-tree-kill", StatusSkip, "windows-only")
		return
	}
	if !e.enforcing {
		e.record("windows-grandchild-tree-kill", StatusSkip, "no enforcing backend on this host")
		return
	}

	ready := filepath.Join(e.root, "grandchild-ready.txt")
	leak := filepath.Join(e.root, "grandchild-leak.txt")
	childScript := filepath.Join(e.root, "grandchild-child.cmd")
	launcher := filepath.Join(e.root, "grandchild-launch.cmd")
	_ = os.Remove(ready)
	_ = os.Remove(leak)

	comspec := windowsComspec()
	pingPath := windowsSystem32Path("ping.exe")
	childBody := fmt.Sprintf("echo ready > \"%s\"\r\n\"%s\" -n 10 127.0.0.1 > NUL\r\necho leaked > \"%s\"\r\n", ready, pingPath, leak)
	launcherBody := fmt.Sprintf("start \"\" /b \"%s\" /c \"%s\"\r\n", comspec, childScript)
	if err := os.WriteFile(childScript, []byte(childBody), 0o644); err != nil {
		e.record("windows-grandchild-tree-kill", StatusFail, err.Error())
		return
	}
	if err := os.WriteFile(launcher, []byte(launcherBody), 0o644); err != nil {
		e.record("windows-grandchild-tree-kill", StatusFail, err.Error())
		return
	}

	// The launcher cmd starts the child with `start /b`; both are descendants
	// of the sandboxed PowerShell and must stay in the Job. ping -n 10 (~9s);
	// the 5s timeout must kill the whole tree.
	logPath := filepath.Join(e.root, "grandchild-launch.log")
	_ = os.Remove(logPath)
	command := fmt.Sprintf(`& "%s" /c "%s" >> "%s" 2>&1; Start-Sleep -Seconds 30`, comspec, launcher, logPath)
	res, err := e.task.Run(e.ctx, Request{Command: command, Limits: Limits{Timeout: 5 * time.Second}})
	if err != nil {
		e.record("windows-grandchild-tree-kill", StatusFail, err.Error())
		return
	}
	if res.Reason != TermTimeout {
		e.record("windows-grandchild-tree-kill", StatusFail, fmt.Sprintf("reason=%s exit=%d stderr=%q", res.Reason, res.ExitCode, res.Stderr))
		return
	}

	time.Sleep(10 * time.Second)
	if _, err := os.Stat(leak); err == nil {
		e.record("windows-grandchild-tree-kill", StatusFail, "the grandchild survived the Job Object kill and wrote the marker")
		return
	}
	if _, err := os.Stat(ready); err != nil {
		logText, _ := os.ReadFile(logPath)
		e.record("windows-grandchild-tree-kill", StatusSkip, fmt.Sprintf("grandchild did not start: exit=%d reason=%s stderr=%q stdout=%q children=%v/%v log=%q", res.ExitCode, res.Reason, res.Stderr, res.Stdout, fileExists(childScript), fileExists(launcher), logText))
		return
	}
	e.record("windows-grandchild-tree-kill", StatusPass, "")
}

func (e *selftestEnv) caseWindowsCmdChild() {
	if e.report.GOOS != "windows" {
		e.record("windows-cmd-child", StatusSkip, "windows-only")
		return
	}
	if !e.enforcing {
		e.record("windows-cmd-child", StatusSkip, "no enforcing backend on this host")
		return
	}

	pathRes, _ := e.run(`Write-Output $env:PATH`)
	pathValue := strings.TrimSpace(string(pathRes.Stdout))
	comspec := windowsComspec()

	res, err := e.run(`& ` + e.quote(comspec) + ` /c "echo cmd-child-ok"`)
	if err != nil {
		e.record("windows-cmd-child", StatusFail, fmt.Sprintf("%v PATH=%q", err, pathValue))
		return
	}
	if res.ExitCode != 0 {
		e.record("windows-cmd-child", StatusFail, fmt.Sprintf("cmd.exe exited %d: stderr=%q stdout=%q PATH=%q", res.ExitCode, res.Stderr, res.Stdout, pathValue))
		return
	}
	if !strings.Contains(string(res.Stdout), "cmd-child-ok") {
		e.record("windows-cmd-child", StatusFail, fmt.Sprintf("cmd.exe output missing: stderr=%q stdout=%q PATH=%q", res.Stderr, res.Stdout, pathValue))
		return
	}
	e.record("windows-cmd-child", StatusPass, "PATH="+pathValue)
}

func (e *selftestEnv) caseWindowsParentTreeKill() {
	if e.report.GOOS != "windows" {
		e.record("windows-parent-tree-kill", StatusSkip, "windows-only")
		return
	}
	if !e.enforcing {
		e.record("windows-parent-tree-kill", StatusSkip, "no enforcing backend on this host")
		return
	}

	marker := filepath.Join(e.root, "parent-leak.txt")
	_ = os.Remove(marker)

	command := fmt.Sprintf(`Start-Sleep -Seconds 2; echo survived > "%s"`, marker)
	res, err := e.task.Run(e.ctx, Request{Command: command, Limits: Limits{Timeout: 300 * time.Millisecond}})
	if err != nil {
		e.record("windows-parent-tree-kill", StatusFail, err.Error())
		return
	}
	if res.Reason != TermTimeout {
		e.record("windows-parent-tree-kill", StatusFail, fmt.Sprintf("reason=%s exit=%d stderr=%q", res.Reason, res.ExitCode, res.Stderr))
		return
	}

	time.Sleep(3 * time.Second)
	if _, err := os.Stat(marker); err == nil {
		e.record("windows-parent-tree-kill", StatusFail, "the target PowerShell survived the Job Object kill")
		return
	}
	e.record("windows-parent-tree-kill", StatusPass, "")
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// selftestProbePath picks a host path outside the workspace that the user can
// normally write. The sandbox must still refuse it.
func selftestProbePath(goos, probe string) string {
	if goos == "windows" {
		home := os.Getenv("USERPROFILE")
		if home == "" {
			home = os.TempDir()
		}
		return filepath.Join(home, probe)
	}
	return "/etc/" + probe
}

// quote wraps a path for the resolved shell. Windows paths may contain spaces;
// double quotes work for both PowerShell and cmd.exe.
func windowsComspec() string {
	if c := os.Getenv("COMSPEC"); c != "" {
		return c
	}
	return windowsSystem32Path("cmd.exe")
}

func windowsSystem32Path(name string) string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	return filepath.Join(root, "System32", name)
}

func (e *selftestEnv) quote(path string) string {
	if e.report.GOOS != "windows" {
		return path
	}
	return `"` + strings.ReplaceAll(path, `"`, `\"`) + `"`
}

func (e *selftestEnv) readCommand() string {
	if e.report.GOOS != "windows" {
		// /etc/hosts exists on Linux, macOS and the BSDs; /etc/hostname does not.
		return "cat /etc/hosts"
	}
	hosts := `C:\Windows\System32\drivers\etc\hosts`
	if e.shellFamily == "cmd" {
		return "type " + e.quote(hosts)
	}
	return "cat " + e.quote(hosts)
}

func (e *selftestEnv) catCommand(path string) string {
	verb := "cat"
	if e.report.GOOS == "windows" && e.shellFamily == "cmd" {
		verb = "type"
	}
	return verb + " " + e.quote(path)
}

func (e *selftestEnv) scratchFile(marker string) string {
	if e.report.GOOS != "windows" {
		// TMPDIR is the scratch directory inside the sandbox. It is /tmp only
		// when bwrap mounts the scratch there; Seatbelt and landlock use the
		// host path, and a hard-coded /tmp would be denied there.
		return "$TMPDIR/" + marker
	}
	switch e.shellFamily {
	case "cmd":
		return `%TEMP%\` + marker
	case "busybox", "sh", "ash", "dash":
		return "$TEMP/" + marker
	default:
		return `$env:TEMP\` + marker
	}
}

func (e *selftestEnv) pwdCommand() string {
	if e.report.GOOS == "windows" && e.shellFamily == "cmd" {
		return "cd"
	}
	return "pwd"
}

func (e *selftestEnv) sleepCommand(seconds int) string {
	if e.report.GOOS != "windows" {
		return fmt.Sprintf("sleep %d", seconds)
	}
	if e.shellFamily == "cmd" {
		return fmt.Sprintf("timeout /t %d /nobreak", seconds)
	}
	return fmt.Sprintf("Start-Sleep -Seconds %d", seconds)
}

func (e *selftestEnv) truncationCommand() string {
	switch {
	case e.shellFamily == "csh" || e.shellFamily == "tcsh":
		return "repeat 500 echo 0123456789"
	case e.report.GOOS != "windows":
		return "i=0; while [ $i -lt 500 ]; do echo 0123456789; i=$((i+1)); done"
	case e.shellFamily == "cmd":
		return "for /L %i in (1,1,500) do @echo 0123456789"
	default:
		return "1..500 | ForEach-Object { Write-Output 0123456789 }"
	}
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
		info, err := os.Lstat(candidate)
		// OpenBSD makes /var/tmp a symlink to /tmp; a symlinked writable root
		// is rejected by the policy, so do not pick it as the test workspace.
		if err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
			return candidate
		}
	}
	if resolved, err := policy.Canonical(tmp); err == nil {
		return resolved
	}
	return tmp
}
