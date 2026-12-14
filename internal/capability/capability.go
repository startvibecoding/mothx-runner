// Package capability selects a sandbox backend from a platform chain and
// records what the selection cannot enforce.
//
// Selection rules (design document §4.2):
//   - A chain with a single candidate is never probed: there is nothing to
//     arbitrate, and an unusable backend is surfaced at execution time as a
//     fail-closed error instead.
//   - A chain with several candidates probes each one functionally, in order,
//     once, and caches the verdict.
//   - When nothing can enforce the policy the outcome follows the fail mode:
//     require refuses, prefer degrades and records, none runs unsandboxed.
package capability

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/startvibecoding/mothx-runner/internal/confine"
	"github.com/startvibecoding/mothx-runner/internal/model"
)

// Candidate is a backend that can be selected from a platform chain.
type Candidate = confine.Backend

// Need is the set of dimensions a policy asks for.
//
// WriteScope is required: without it there is no blast radius at all.
// DenyEntries and DenyExec are preferred: a backend that cannot enforce them
// is still usable, but the result must report the gap instead of pretending
// the policy is fully enforced.
type Need struct {
	WriteScope  bool
	DenyEntries bool
	DenyExec    bool
	// DenyDefault is required when the caller explicitly asks for the
	// high-security profile: silently falling back to write-scope would be a
	// downgrade, so a backend that cannot enforce it is not selected.
	DenyDefault bool
}

// Empty reports whether nothing needs to be enforced.
func (n Need) Empty() bool {
	return !n.WriteScope && !n.DenyEntries && !n.DenyExec && !n.DenyDefault
}

// MissingRequired returns the required dimensions the candidate cannot enforce.
func (n Need) MissingRequired(caps model.Caps) []string {
	var missing []string
	if n.WriteScope && !caps.WriteScope {
		missing = append(missing, "write-scope")
	}
	if n.DenyDefault && !caps.DenyDefault {
		missing = append(missing, "deny-default")
	}
	return missing
}

// MissingPreferred returns the preferred dimensions the candidate cannot
// enforce.
func (n Need) MissingPreferred(caps model.Caps) []string {
	var missing []string
	if n.DenyEntries && !caps.DenyEntries {
		missing = append(missing, "deny")
	}
	if n.DenyExec && !caps.DenyExec {
		missing = append(missing, "deny-exec")
	}
	return missing
}

// Missing returns every missing dimension, required first.
func (n Need) Missing(caps model.Caps) []string {
	return append(n.MissingRequired(caps), n.MissingPreferred(caps)...)
}

// Selection is the outcome of choosing a backend.
type Selection struct {
	Backend      Candidate
	Enforcement  model.Enforcement
	Gaps         []string
	Degradations []model.Degradation
	// Probed reports whether a functional probe was run for the selection.
	Probed bool
}

// Chain is a platform's ordered candidate list with a cached probe verdict per
// candidate.
type Chain struct {
	candidates []Candidate

	mu      sync.Mutex
	probed  map[string]bool
	verdict map[string]error
}

// NewChain builds a chain. The last candidate is conventionally the "none"
// backend, which never needs probing.
func NewChain(candidates ...Candidate) *Chain {
	return &Chain{
		candidates: candidates,
		probed:     make(map[string]bool),
		verdict:    make(map[string]error),
	}
}

// Candidates returns the chain in order.
func (c *Chain) Candidates() []Candidate {
	return append([]Candidate{}, c.candidates...)
}

// NoSandbox is the selection for an explicit "no sandbox" mode.
//
// Mode none means "run without a sandbox"; the fail mode is irrelevant
// there, so the none backend is selected without probing or arbitration.
func (c *Chain) NoSandbox() (*Selection, error) {
	if len(c.candidates) == 0 {
		return nil, errors.New("empty backend chain")
	}
	last := c.candidates[len(c.candidates)-1]
	if !isNone(last) {
		return nil, errors.New("the backend chain has no none backend")
	}
	return &Selection{Backend: last, Enforcement: model.EnforcementNone}, nil
}

// Select picks the first candidate that can enforce the need.
//
// Probing only happens when the chain has more than one candidate, and only
// for candidates that can actually satisfy the need; see the package comment
// for the rationale.
func (c *Chain) Select(ctx context.Context, need Need, fail model.FailMode) (*Selection, error) {
	if len(c.candidates) == 0 {
		return nil, errors.New("empty backend chain")
	}
	if !fail.Valid() {
		return nil, fmt.Errorf("invalid fail mode %q", fail)
	}

	// fail mode "none" means "run without a sandbox", so the none backend is
	// selected directly instead of the strongest one.
	if fail == model.FailNone {
		last := c.candidates[len(c.candidates)-1]
		missing := need.Missing(last.Caps())
		return &Selection{
			Backend:     last,
			Enforcement: enforcementFor(last, missing),
			Gaps:        missing,
		}, nil
	}

	multi := len(c.candidates) > 1
	var degradations []model.Degradation
	var lastGaps []string

	for _, candidate := range c.candidates {
		required := need.MissingRequired(candidate.Caps())
		preferred := need.MissingPreferred(candidate.Caps())

		if len(required) > 0 {
			lastGaps = required
			if fail == model.FailRequire {
				return nil, fmt.Errorf("backend %s cannot enforce %s and fail mode is %q",
					candidate.Name(), strings.Join(required, ", "), fail)
			}
			degradations = append(degradations, model.Degradation{
				Code:      "capability-missing",
				Dimension: strings.Join(required, ","),
				Reason:    candidate.Name() + " cannot enforce " + strings.Join(required, ", "),
				Severity:  model.SeverityWarn,
			})
			continue
		}

		// A preferred dimension that the backend cannot enforce is a gap, not
		// a reason to skip the backend -- unless the policy demands full
		// enforcement, in which case require mode refuses.
		if len(preferred) > 0 {
			if fail == model.FailRequire {
				return nil, fmt.Errorf("backend %s cannot enforce %s and fail mode is %q",
					candidate.Name(), strings.Join(preferred, ", "), fail)
			}
			degradations = append(degradations, model.Degradation{
				Code:      "capability-missing",
				Dimension: strings.Join(preferred, ","),
				Reason:    candidate.Name() + " cannot enforce " + strings.Join(preferred, ", "),
				Severity:  model.SeverityWarn,
			})
		}

		probed := false
		if multi && !isNone(candidate) {
			if err := c.probe(ctx, candidate); err != nil {
				degradations = append(degradations, model.Degradation{
					Code:      "backend-unavailable",
					Dimension: "backend",
					Reason:    candidate.Name() + " probe failed: " + err.Error(),
					Severity:  model.SeverityWarn,
				})
				continue
			}
			probed = true
		}

		return &Selection{
			Backend:      candidate,
			Enforcement:  enforcementFor(candidate, preferred),
			Gaps:         preferred,
			Degradations: degradations,
			Probed:       probed,
		}, nil
	}

	// Nothing in the chain satisfied the need.
	if fail == model.FailRequire {
		return nil, fmt.Errorf("no backend in the chain can enforce %s", strings.Join(lastGaps, ", "))
	}
	last := c.candidates[len(c.candidates)-1]
	return &Selection{
		Backend:      last,
		Enforcement:  enforcementFor(last, lastGaps),
		Gaps:         lastGaps,
		Degradations: degradations,
	}, nil
}

func (c *Chain) probe(ctx context.Context, candidate Candidate) error {
	name := candidate.Name()

	c.mu.Lock()
	done, ok := c.probed[name]
	verdict := c.verdict[name]
	c.mu.Unlock()
	if done && ok {
		return verdict
	}

	err := candidate.Probe(ctx)

	c.mu.Lock()
	c.probed[name] = true
	c.verdict[name] = err
	c.mu.Unlock()
	return err
}

// ResetProbeCache drops cached verdicts. It exists for tests and for doctor
// runs that must re-check the current host state.
func (c *Chain) ResetProbeCache() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.probed = make(map[string]bool)
	c.verdict = make(map[string]error)
}

func enforcementFor(candidate Candidate, gaps []string) model.Enforcement {
	if isNone(candidate) {
		return model.EnforcementNone
	}
	if len(gaps) > 0 {
		return model.EnforcementPartial
	}
	return model.EnforcementFull
}

// noneBackend is implemented by the "none" backend so that selection can
// skip probing it.
type noneBackend = confine.NoneMarker

func isNone(candidate Candidate) bool {
	if n, ok := candidate.(noneBackend); ok {
		return n.IsNone()
	}
	return candidate.Name() == "none"
}
