//go:build windows

package exec

import (
	"context"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/startvibecoding/mothx-runner/internal/model"
)

func cmdExe(t *testing.T) string {
	t.Helper()
	path, err := exec.LookPath("cmd.exe")
	if err != nil {
		t.Skipf("cmd.exe is unavailable: %v", err)
	}
	return path
}

func TestWindowsExitCodeAndOutput(t *testing.T) {
	out, err := Run(context.Background(), Options{
		Argv: []string{cmdExe(t), "/c", "echo hello & exit 3"},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if out.ExitCode != 3 {
		t.Fatalf("exit code = %d, want 3", out.ExitCode)
	}
	if !strings.Contains(string(out.Stdout), "hello") {
		t.Fatalf("stdout = %q", out.Stdout)
	}
}

func TestWindowsTimeout(t *testing.T) {
	out, err := Run(context.Background(), Options{
		Argv:        []string{cmdExe(t), "/c", "ping -n 10 127.0.0.1 > NUL"},
		Timeout:     300 * time.Millisecond,
		GracePeriod: 100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if out.Reason != model.TermTimeout {
		t.Fatalf("reason = %q, want timeout", out.Reason)
	}
}

func TestWindowsTreeContainedIsReported(t *testing.T) {
	out, err := Run(context.Background(), Options{
		Argv:          []string{cmdExe(t), "/c", "exit 0"},
		TreeContained: true,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !out.TreeKilled {
		t.Fatal("TreeContained must be reported as TreeKilled")
	}
}
