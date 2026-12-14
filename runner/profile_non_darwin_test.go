//go:build !darwin

package runner

import (
	"context"
	"testing"
)

// An explicit high-security profile must fail closed where no backend can
// enforce it; silently running under write-scope or unsandboxed would be a
// downgrade the caller never asked for.
func TestDenyDefaultProfileFailsClosedOffMacOS(t *testing.T) {
	r := newTestRunner(t)
	_, err := r.RunOnce(context.Background(), Policy{
		WorkspaceRoots: []string{t.TempDir()},
		Mode:           ModeStandard,
		Profile:        ProfileDenyDefault,
	}, Request{Command: "echo hi"})
	if err == nil {
		t.Fatal("deny-default must not run on a host without a supporting backend")
	}
}
