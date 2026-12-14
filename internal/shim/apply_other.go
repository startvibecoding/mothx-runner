//go:build !linux && !openbsd

package shim

import "errors"

// Apply reports that this platform cannot honour the spec.
//
// On Windows the equivalent belongs to Job Objects (design document §6.5,
// phase P2); on the BSDs and macOS the limits belong to the platform
// backends that are not implemented yet. An empty spec is always accepted so
// that callers need no special case.
func Apply(spec Spec) error {
	if err := spec.Validate(); err != nil {
		return err
	}
	if len(spec.Unveil) > 0 || spec.Pledge != "" {
		return errors.New("unveil and pledge are only available on openbsd")
	}
	if spec.Landlock != nil && len(spec.Landlock.WriteRoots) > 0 {
		return errors.New("landlock is only available on linux")
	}
	if spec.Empty() {
		return nil
	}
	return errors.New("process limits are not implemented on this platform")
}
