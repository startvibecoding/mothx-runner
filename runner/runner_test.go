package runner

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/startvibecoding/mothx-runner/internal/backend/none"
	"github.com/startvibecoding/mothx-runner/internal/confine"
)

// noneOnlyChain is a chain that cannot enforce anything.
func noneOnlyChain() []confine.Backend {
	return []confine.Backend{none.New()}
}

func newTestRunner(t *testing.T) *Runner {
	t.Helper()
	opts := Options{StateDir: t.TempDir()}
	if runtime.GOOS == "openbsd" {
		// OpenBSD's only enforcing backend is applied through the shim, so
		// tests need the helper binary just like the CLI --helper path.
		opts.HelperPath = buildHelper(t)
	}
	r, err := New(opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return r
}

func standardPolicy(root string) Policy {
	return Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard}
}

// requireSandbox skips a test when the host cannot enforce a write scope.
func requireSandbox(t *testing.T, res *Result) {
	t.Helper()
	if res.Backend == "none" || res.Enforcement == EnforcementNone {
		t.Skipf("no enforcing backend on this host (backend=%s)", res.Backend)
	}
}

func TestRunOnceWritesInsideRoot(t *testing.T) {
	r := newTestRunner(t)
	root := t.TempDir()

	res, err := r.RunOnce(context.Background(), standardPolicy(root), Request{
		Command: "echo hi > " + filepath.Join(root, "out.txt"),
	})
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	requireSandbox(t, res)

	if res.ExitCode != 0 || res.Reason != TermExited {
		t.Fatalf("result = %+v", res)
	}
	if _, err := os.Stat(filepath.Join(root, "out.txt")); err != nil {
		t.Fatalf("file not created: %v", err)
	}
	if res.Network != NetworkNotIsolated {
		t.Fatalf("network = %q, want %q", res.Network, NetworkNotIsolated)
	}
	if len(res.WritableRoots) == 0 {
		t.Fatal("the result must report the writable roots")
	}
}

func TestRunOnceDeniesWritesOutsideRoots(t *testing.T) {
	r := newTestRunner(t)
	root := t.TempDir()

	probe := outsideProbePath("mothx-runner-probe")
	res, err := r.RunOnce(context.Background(), standardPolicy(root), Request{
		Command: "echo hi > " + quoteProbePath(probe),
	})
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	requireSandbox(t, res)

	if res.ExitCode == 0 {
		t.Fatal("writing outside the writable set must fail")
	}
	if !res.Denied {
		t.Fatalf("the denial must be recognised, stderr=%q", res.Stderr)
	}
	if _, err := os.Stat(probe); err == nil {
		os.Remove(probe)
		t.Fatal("the write escaped the sandbox")
	}
}

func TestRunOnceReadsStayUnrestricted(t *testing.T) {
	r := newTestRunner(t)
	root := t.TempDir()

	res, err := r.RunOnce(context.Background(), standardPolicy(root), Request{
		Command: readProbeCommand(),
	})
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if res.ExitCode != 0 || len(strings.TrimSpace(string(res.Stdout))) == 0 {
		t.Fatalf("reads must stay unrestricted: %+v", res)
	}
}

func TestGovernanceFilesStayReadOnly(t *testing.T) {
	r := newTestRunner(t)
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, ".git", "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(root, ".git", "config")
	if err := os.WriteFile(config, []byte("orig\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := r.RunOnce(context.Background(), standardPolicy(root), Request{
		Command: "echo hacked >> " + config,
	})
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	requireSandbox(t, res)

	content, err := os.ReadFile(config)
	if err != nil || string(content) != "orig\n" {
		t.Fatalf("governance file changed: %q (%v)", content, err)
	}
	if !res.Denied {
		t.Fatalf("the denial must be recognised, stderr=%q", res.Stderr)
	}
}

func TestStrictModeKeepsRootsReadOnly(t *testing.T) {
	r := newTestRunner(t)
	root := workspaceRoot(t)

	res, err := r.RunOnce(context.Background(), Policy{WorkspaceRoots: []string{root}, Mode: ModeStrict}, Request{
		Command: "echo hi > " + filepath.Join(root, "out.txt"),
	})
	if err != nil {
		if runtime.GOOS == "netbsd" || runtime.GOOS == "dragonfly" {
			t.Skipf("no enforcing backend can satisfy strict mode: %v", err)
		}
		t.Fatalf("RunOnce: %v", err)
	}
	requireSandbox(t, res)

	if res.ExitCode == 0 {
		t.Fatal("strict mode must keep the workspace root read-only")
	}
	if _, err := os.Stat(filepath.Join(root, "out.txt")); err == nil {
		t.Fatal("the file must not exist")
	}
}

func TestTaskBuildCache(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX command checks")
	}
	engine := newTestRunner(t)
	root := t.TempDir()
	subdir := filepath.Join(root, "src")
	if err := os.Mkdir(subdir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []Mode{ModeStrict, ModeStandard} {
		t.Run(string(mode), func(t *testing.T) {
			policy := Policy{WorkspaceRoots: []string{root}, Mode: mode, CredentialMaskEnv: []string{"UV_CACHE_DIR"}}
			task, err := engine.Task("cache-"+string(mode), policy)
			if err != nil {
				t.Fatal(err)
			}
			first, err := task.Run(t.Context(), Request{WorkDir: subdir, Argv: []string{"/bin/sh", "-c", `set -eu
test "$(basename "$PWD")" = src
test -z "${UV_CACHE_DIR:-}"
for directory in "$XDG_CACHE_HOME" "$GOCACHE" "$npm_config_cache" "$PIP_CACHE_DIR" "$CCACHE_DIR"; do
  mkdir -p "$directory" && echo built > "$directory/probe"
done
printf %s "$XDG_CACHE_HOME"`}})
			if err != nil {
				t.Fatal(err)
			}
			requireSandbox(t, first)
			cache := string(first.Stdout)
			if first.ExitCode != 0 || !strings.HasPrefix(cache, filepath.Dir(task.Scratch())+string(filepath.Separator)) {
				t.Fatalf("cache=%q exit=%d stderr=%s", cache, first.ExitCode, first.Stderr)
			}
			second, err := task.Run(t.Context(), Request{Argv: []string{"/bin/sh", "-c", `test -d src && cat "$GOCACHE/probe"`}})
			if err != nil || string(second.Stdout) != "built\n" {
				t.Fatalf("cache reuse or working directory: %v %+v", err, second)
			}
			if err := task.Close(true); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(cache); !os.IsNotExist(err) {
				t.Fatal("task cache survived deletion")
			}
		})
	}
}

func TestTaskKeepsScratchCwdAndEnvAcrossCommands(t *testing.T) {
	r := newTestRunner(t)
	root := t.TempDir()

	task, err := r.Task("task-1", standardPolicy(root))
	if err != nil {
		t.Fatalf("Task: %v", err)
	}
	defer func() { _ = task.Close(true) }()

	scratchFile := "$TMPDIR/mothx-runner-continuity"
	envRef := "$MOTHX_TASK"
	catCommand := "cat " + scratchFile
	if runtime.GOOS == "windows" {
		scratchFile = `"$env:TEMP\mothx-runner-continuity"`
		envRef = "$env:MOTHX_TASK"
		catCommand = "cat " + scratchFile
	}

	first, err := task.Run(context.Background(), Request{
		Command: "echo persisted > " + scratchFile + "; pwd; echo " + envRef,
		Env:     map[string]string{"MOTHX_TASK": "value"},
	})
	if err != nil {
		t.Fatalf("first run: %v", err)
	}
	requireSandbox(t, first)
	if !strings.Contains(string(first.Stdout), filepath.Base(root)) {
		t.Fatalf("the task working directory must be the workspace root, root=%q stdout=%q", root, first.Stdout)
	}
	if !strings.Contains(string(first.Stdout), "value") {
		t.Fatalf("the request environment overlay must apply, stdout=%q", first.Stdout)
	}

	second, err := task.Run(context.Background(), Request{Command: catCommand})
	if err != nil {
		t.Fatalf("second run: %v", err)
	}
	if !strings.Contains(string(second.Stdout), "persisted") {
		t.Fatalf("the scratch directory must persist across commands, stdout=%q stderr=%q", second.Stdout, second.Stderr)
	}
}

func TestTaskEnvOverlayPersists(t *testing.T) {
	r := newTestRunner(t)
	root := t.TempDir()

	task, err := r.Task("task-1", standardPolicy(root))
	if err != nil {
		t.Fatalf("Task: %v", err)
	}
	defer func() { _ = task.Close(true) }()

	if err := task.SetEnv(map[string]string{"MOTHX_PERSIST": "yes"}); err != nil {
		t.Fatalf("SetEnv: %v", err)
	}
	envRef := "$MOTHX_PERSIST"
	if runtime.GOOS == "windows" {
		envRef = "$env:MOTHX_PERSIST"
	}
	res, err := task.Run(context.Background(), Request{Command: "echo " + envRef})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !strings.Contains(string(res.Stdout), "yes") {
		t.Fatalf("the task overlay must persist, stdout=%q", res.Stdout)
	}
}

func TestTaskModeSwitchAppliesToLaterCommands(t *testing.T) {
	r := newTestRunner(t)
	root := workspaceRoot(t)

	task, err := r.Task("task-1", standardPolicy(root))
	if err != nil {
		t.Fatalf("Task: %v", err)
	}
	defer func() { _ = task.Close(true) }()

	if err := task.SetMode(ModeStrict); err != nil {
		t.Fatalf("SetMode: %v", err)
	}
	res, err := task.Run(context.Background(), Request{Command: "echo hi > " + filepath.Join(root, "out.txt")})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	requireSandbox(t, res)
	if res.Mode != ModeStrict {
		t.Fatalf("mode = %q, want strict", res.Mode)
	}
	if res.ExitCode == 0 {
		t.Fatal("the stricter mode must apply to later commands")
	}
}

func TestExplicitShellIsNeverReplaced(t *testing.T) {
	r := newTestRunner(t)
	root := t.TempDir()

	_, err := r.RunOnce(context.Background(), standardPolicy(root), Request{
		Command: "echo hi",
		Shell:   "/nonexistent/shell",
	})
	if err == nil {
		t.Fatal("an unusable explicit shell must fail")
	}
	if !strings.Contains(err.Error(), "explicit shell") {
		t.Fatalf("error must name the explicit shell: %v", err)
	}
}

func TestArgvRunsWithoutAShell(t *testing.T) {
	r := newTestRunner(t)
	root := t.TempDir()

	argv := []string{"/bin/sh", "-c", "echo argv"}
	if runtime.GOOS == "windows" {
		shell := os.Getenv("COMSPEC")
		if shell == "" {
			shell = "cmd.exe"
		}
		argv = []string{shell, "/c", "echo argv"}
	}
	res, err := r.RunOnce(context.Background(), standardPolicy(root), Request{
		Argv: argv,
	})
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if res.Shell != "" {
		t.Fatalf("argv mode must not resolve a shell, got %q", res.Shell)
	}
	if !strings.Contains(string(res.Stdout), "argv") {
		t.Fatalf("stdout = %q", res.Stdout)
	}
}

func TestRequestValidation(t *testing.T) {
	r := newTestRunner(t)
	root := t.TempDir()

	if _, err := r.RunOnce(context.Background(), standardPolicy(root), Request{}); err == nil {
		t.Fatal("a request without a command must be rejected")
	}
	if _, err := r.RunOnce(context.Background(), standardPolicy(root), Request{
		Command: "echo hi",
		WorkDir: t.TempDir(),
	}); err == nil {
		t.Fatal("a work directory outside the writable set must be rejected")
	}
	if _, err := r.Task("../escape", standardPolicy(root)); err == nil {
		t.Fatal("an unsafe task id must be rejected")
	}
}

func TestRequireFailModeRefusesUnenforceablePolicy(t *testing.T) {
	r := newTestRunner(t)
	root := t.TempDir()

	// A chain that can only run unsandboxed must be refused when the policy
	// demands enforcement.
	r.setChain(noneOnlyChain()...)
	_, err := r.RunOnce(context.Background(), Policy{
		WorkspaceRoots: []string{root},
		Mode:           ModeStandard,
		FailMode:       FailRequire,
	}, Request{Command: "echo hi"})
	if err == nil {
		t.Fatal("require mode must refuse a chain that cannot enforce the policy")
	}
}

func TestNoneModeRunsUnsandboxedAndSaysSo(t *testing.T) {
	r := newTestRunner(t)
	root := t.TempDir()

	res, err := r.RunOnce(context.Background(), Policy{WorkspaceRoots: []string{root}, Mode: ModeNone}, Request{
		Command: "echo hi",
	})
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if res.Enforcement != EnforcementNone {
		t.Fatalf("enforcement = %q, want none", res.Enforcement)
	}
	if res.Network != NetworkNotIsolated {
		t.Fatalf("network = %q", res.Network)
	}
}

func TestTimeoutIsReported(t *testing.T) {
	r := newTestRunner(t)
	root := t.TempDir()

	res, err := r.RunOnce(context.Background(), standardPolicy(root), Request{
		Command: "sleep 30",
		Limits:  Limits{Timeout: 200 * time.Millisecond},
	})
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if res.Reason != TermTimeout {
		t.Fatalf("reason = %q, want timeout", res.Reason)
	}
}

func TestJobRunsInBackground(t *testing.T) {
	r := newTestRunner(t)
	root := t.TempDir()

	task, err := r.Task("task-1", standardPolicy(root))
	if err != nil {
		t.Fatalf("Task: %v", err)
	}
	defer func() { _ = task.Close(true) }()

	job, err := task.Start(context.Background(), Request{Command: "sleep 30"})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if job.PID() <= 0 {
		t.Fatal("a started job must expose a pid")
	}

	// A later command in the same task still runs while the job is alive.
	if _, err := task.Run(context.Background(), Request{Command: "echo concurrent"}); err != nil {
		t.Fatalf("concurrent run: %v", err)
	}

	job.Kill()
	res := job.Wait()
	if res.Reason != TermCanceled {
		t.Fatalf("reason = %q, want canceled", res.Reason)
	}
	select {
	case <-job.Done():
	default:
		t.Fatal("Done must be closed after Wait")
	}
}

func TestOutputTruncationIsReported(t *testing.T) {
	r, err := New(Options{StateDir: t.TempDir(), MaxOutput: 128})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	root := t.TempDir()

	command := "i=0; while [ $i -lt 500 ]; do echo 0123456789; i=$((i+1)); done"
	if runtime.GOOS == "windows" {
		command = "1..500 | ForEach-Object { Write-Output 0123456789 }"
	}
	res, err := r.RunOnce(context.Background(), standardPolicy(root), Request{
		Command: command,
	})
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if res.TruncatedStdout == 0 {
		t.Fatal("truncation must be reported")
	}
	if len(res.Stdout) > 128 {
		t.Fatalf("retained %d bytes, want at most 128", len(res.Stdout))
	}
}

func TestTaskIsReusedByID(t *testing.T) {
	r := newTestRunner(t)
	root := t.TempDir()

	first, err := r.Task("task-1", standardPolicy(root))
	if err != nil {
		t.Fatalf("Task: %v", err)
	}
	second, err := r.Task("task-1", standardPolicy(root))
	if err != nil {
		t.Fatalf("Task again: %v", err)
	}
	if first.Scratch() != second.Scratch() {
		t.Fatal("the same task id must resolve to the same context")
	}
	if err := first.Close(true); err != nil {
		t.Fatalf("Close: %v", err)
	}
}
