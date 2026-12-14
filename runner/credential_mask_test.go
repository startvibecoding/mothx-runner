//go:build !windows

package runner

import (
	"context"
	"strings"
	"testing"
)

func TestCredentialMaskEnvDropsVariables(t *testing.T) {
	t.Setenv("MOTHX_TEST_SECRET", "hunter2")
	r, err := New(Options{StateDir: t.TempDir()})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	res, err := r.RunOnce(context.Background(), Policy{
		WorkspaceRoots:    []string{t.TempDir()},
		Mode:              ModeStandard,
		EnvMode:           "inherit",
		CredentialMaskEnv: []string{"MOTHX_TEST_SECRET"},
	}, Request{Command: `printf '%s' "${MOTHX_TEST_SECRET:-absent}"`})
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if got := strings.TrimSpace(string(res.Stdout)); got != "absent" {
		t.Fatalf("masked variable reached the command: %q", got)
	}
}
