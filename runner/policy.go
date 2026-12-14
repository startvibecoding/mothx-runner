package runner

import (
	"errors"
	"fmt"
	"sort"

	"github.com/startvibecoding/mothx-runner/internal/policy"
)

// ErrTaskPolicyMismatch means an existing task was opened with a policy that
// differs structurally from the one it was created with. Reusing the id with
// a different boundary would silently change the sandbox, so the caller must
// pick a new id (or reset the task) instead.
var ErrTaskPolicyMismatch = errors.New("task already exists with a different policy")

// samePolicy compares the structural parts of two normalised policies.
//
// The working directory and the environment overlay are mutable task state,
// so they are not part of the identity; mode and fail mode are, because they
// define the boundary the task runs under.
func samePolicy(a, b *policy.IR) bool {
	if a == nil || b == nil {
		return false
	}
	if a.Mode != b.Mode || a.FailMode != b.FailMode || a.Scope != b.Scope || a.Profile != b.Profile || a.ProtectGit != b.ProtectGit {
		return false
	}
	if a.EnvMode != b.EnvMode {
		return false
	}
	// Scratch and cache directories are task infrastructure derived at
	// creation, and the working directory and environment overlay are mutable
	// task state, so none of them are part of the policy identity.
	if !samePaths(a.WorkspaceRoots, b.WorkspaceRoots) ||
		!samePaths(a.ExtraWritable, b.ExtraWritable) {
		return false
	}
	if a.VirtualCommands != b.VirtualCommands {
		return false
	}
	if !sameStrings(a.EnvAllow, b.EnvAllow) ||
		!sameStrings(a.CredentialMask, b.CredentialMask) ||
		!sameStrings(a.CredentialMaskEnv, b.CredentialMaskEnv) {
		return false
	}
	return sameDeny(a.Deny, b.Deny)
}

func samePaths(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if policy.Key(a[i]) != policy.Key(b[i]) {
			return false
		}
	}
	return true
}

func samePath(a string, b string) bool {
	return policy.Key(a) == policy.Key(b)
}

// sameCwd reports whether two paths are the same canonical location. It is
// unused today but kept for callers that want to compare effective cwds after
// normalisation.
func sameCwd(a string, b string) bool { return samePath(a, b) }

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func sameDeny(a, b []policy.DenyEntry) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if policy.Key(a[i].Path) != policy.Key(b[i].Path) || a[i].Disposition != b[i].Disposition {
			return false
		}
	}
	return true
}

// checkSamePolicy normalises the stored policy and compares it with the
// already-normalised request.
func checkSamePolicy(id string, storedInput policy.Input, requested *policy.IR) error {
	stored, err := normalizeInput(storedInput)
	if err != nil {
		return fmt.Errorf("existing task %q: %w", id, err)
	}
	if !samePolicy(stored, requested) {
		return fmt.Errorf("%w: %q; use a new task id or reset the task", ErrTaskPolicyMismatch, id)
	}
	return nil
}

// normalizeInput normalises a policy input for comparison, sorting the caller
// deny list so that order does not matter.
func normalizeInput(in policy.Input) (*policy.IR, error) {
	in.Deny = append([]string{}, in.Deny...)
	sort.Strings(in.Deny)
	ir, err := policy.Normalize(in)
	if err != nil {
		return nil, fmt.Errorf("normalize policy for comparison: %w", err)
	}
	return ir, nil
}
