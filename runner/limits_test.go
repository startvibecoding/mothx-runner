package runner

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

var (
	helperOnce sync.Once
	helperPath string
	helperErr  error
)

// buildHelper compiles the mothx-runner binary once per test binary: the
// resource-limit shim is a separate process by design.
func buildHelper(t *testing.T) string {
	t.Helper()
	helperOnce.Do(func() {
		dir, err := os.MkdirTemp("", "mothx-helper-")
		if err != nil {
			helperErr = err
			return
		}
		path := filepath.Join(dir, "mothx-runner")
		if runtime.GOOS == "windows" {
			path += ".exe"
		}
		cmd := exec.Command("go", "build", "-o", path, "../cmd/mothx-runner")
		if out, err := cmd.CombinedOutput(); err != nil {
			helperErr = err
			t.Logf("go build failed: %s", out)
			return
		}
		helperPath = path
	})
	if helperErr != nil {
		t.Skipf("cannot build the helper binary: %v", helperErr)
	}
	return helperPath
}

func TestShimSpecMapping(t *testing.T) {
	spec, applied := shimSpec(Limits{
		MaxOpenFiles: 64,
		MaxFileSize:  1024,
		MaxProcs:     8,
		MaxMemory:    1 << 30,
		CPUTime:      1500 * time.Millisecond,
	})

	if len(spec.RLimits) != 5 {
		t.Fatalf("spec = %+v, want five limits", spec.RLimits)
	}
	if len(applied) != 5 {
		t.Fatalf("applied = %v", applied)
	}

	byResource := map[string]uint64{}
	for _, limit := range spec.RLimits {
		byResource[limit.Resource] = limit.Soft
	}
	if byResource["nofile"] != 64 || byResource["fsize"] != 1024 || byResource["nproc"] != 8 {
		t.Fatalf("unexpected mapping: %+v", byResource)
	}
	// CPU time is expressed in whole seconds and rounded up.
	if byResource["cpu"] != 2 {
		t.Fatalf("cpu limit = %d, want 2 (rounded up from 1.5s)", byResource["cpu"])
	}

	empty, applied := shimSpec(Limits{Timeout: time.Second, MaxOutput: 10})
	if !empty.Empty() || len(applied) != 0 {
		t.Fatalf("timeout and output caps must not produce a shim spec: %+v", empty)
	}
}

func TestResourceLimitsAreApplied(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("nofile/fsize are Unix rlimits; Windows uses Job Objects and does not map them")
	}
	helper := buildHelper(t)
	r, err := New(Options{StateDir: t.TempDir(), HelperPath: helper})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	root := t.TempDir()

	res, err := r.RunOnce(context.Background(), Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard}, Request{
		Command: "cat /proc/self/limits",
		Limits: Limits{
			MaxOpenFiles: 256,
			MaxFileSize:  1 << 20,
		},
	})
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("reading the limits failed: %s", res.Stderr)
	}

	out := string(res.Stdout)
	if !strings.Contains(out, "Max open files") || !strings.Contains(out, "256") {
		t.Fatalf("the open-file limit was not applied:\n%s", out)
	}
	if !strings.Contains(out, "Max file size") || !strings.Contains(out, "1048576") {
		t.Fatalf("the file-size limit was not applied:\n%s", out)
	}
	if len(res.AppliedLimits) != 2 {
		t.Fatalf("applied limits = %v, want two entries", res.AppliedLimits)
	}
}

func TestFileSizeLimitStopsLargeWrites(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fsize is a Unix rlimit; Windows has no Job Object equivalent")
	}
	helper := buildHelper(t)
	r, err := New(Options{StateDir: t.TempDir(), HelperPath: helper})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	root := t.TempDir()
	target := filepath.Join(root, "big.bin")

	res, err := r.RunOnce(context.Background(), Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard}, Request{
		Command: "dd if=/dev/zero of=" + target + " bs=1M count=8 2>/dev/null",
		Limits:  Limits{MaxFileSize: 1 << 20},
	})
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if res.ExitCode == 0 && res.Signal == 0 {
		t.Fatalf("writing 8 MiB under a 1 MiB limit must fail: %+v", res)
	}

	info, statErr := os.Stat(target)
	if statErr == nil && info.Size() > 1<<20 {
		t.Fatalf("the file grew past the limit: %d bytes", info.Size())
	}
}

func TestShimSpecIsNotLeakedToTheCommand(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("nofile is a Unix rlimit; Windows uses Job Objects")
	}
	helper := buildHelper(t)
	r, err := New(Options{StateDir: t.TempDir(), HelperPath: helper})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	root := t.TempDir()

	res, err := r.RunOnce(context.Background(), Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard}, Request{
		Command: "env",
		Limits:  Limits{MaxOpenFiles: 256},
	})
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if strings.Contains(string(res.Stdout), "MOTHX_RUNNER_SHIM_SPEC") {
		t.Fatalf("the shim spec leaked into the command environment:\n%s", res.Stdout)
	}
}

func TestResourceLimitsDegradeWithoutHelper(t *testing.T) {
	r, err := New(Options{
		StateDir:   t.TempDir(),
		HelperPath: filepath.Join(t.TempDir(), "no-helper"),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	root := t.TempDir()

	res, err := r.RunOnce(context.Background(), Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard}, Request{
		Command: "echo hi",
		Limits:  Limits{MaxOpenFiles: 256},
	})
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("the command must still run: %+v", res)
	}
	if len(res.AppliedLimits) != 0 {
		t.Fatalf("no limit can be applied without a helper: %v", res.AppliedLimits)
	}

	var found bool
	for _, degradation := range res.Degradations {
		if degradation.Code == "resource-limits-unavailable" {
			found = true
		}
	}
	if !found {
		t.Fatalf("the missing helper must be reported as a degradation: %+v", res.Degradations)
	}
}

func TestNoLimitsMeansNoShim(t *testing.T) {
	r := newTestRunner(t)
	root := t.TempDir()

	res, err := r.RunOnce(context.Background(), Policy{WorkspaceRoots: []string{root}, Mode: ModeStandard}, Request{
		Command: "echo hi",
	})
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if len(res.AppliedLimits) != 0 {
		t.Fatalf("no limits were requested, got %v", res.AppliedLimits)
	}
}
