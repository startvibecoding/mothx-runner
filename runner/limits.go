package runner

import (
	"fmt"
	"time"

	"github.com/startvibecoding/mothx-runner/internal/shim"
)

// shimSpec turns the requested resource limits into a shim spec and a
// human-readable list of what was applied.
func shimSpec(limits Limits) (shim.Spec, []string) {
	var spec shim.Spec
	var applied []string

	add := func(resource string, value uint64) {
		spec.RLimits = append(spec.RLimits, shim.RLimit{Resource: resource, Soft: value, Hard: value})
		applied = append(applied, fmt.Sprintf("%s=%d", resource, value))
	}

	if limits.MaxOpenFiles > 0 {
		add("nofile", uint64(limits.MaxOpenFiles))
	}
	if limits.MaxFileSize > 0 {
		add("fsize", uint64(limits.MaxFileSize))
	}
	if limits.MaxProcs > 0 {
		add("nproc", uint64(limits.MaxProcs))
	}
	if limits.MaxMemory > 0 {
		add("as", uint64(limits.MaxMemory))
	}
	if limits.CPUTime > 0 {
		// RLIMIT_CPU is expressed in whole seconds, rounded up so that a
		// sub-second request does not become "no limit".
		seconds := uint64((limits.CPUTime + time.Second - 1) / time.Second)
		if seconds == 0 {
			seconds = 1
		}
		add("cpu", seconds)
	}

	return spec, applied
}
