package capability

import (
	"context"
	"errors"
	"testing"

	"github.com/startvibecoding/mothx-runner/internal/confine"
	"github.com/startvibecoding/mothx-runner/internal/model"
)

type fakeBackend struct {
	name     string
	caps     model.Caps
	probeErr error
	probes   int
}

func (f *fakeBackend) Name() string     { return f.name }
func (f *fakeBackend) Caps() model.Caps { return f.caps }
func (f *fakeBackend) Probe(context.Context) error {
	f.probes++
	return f.probeErr
}

func (f *fakeBackend) Confine(_ context.Context, req confine.Request) (*confine.ConfinedArgv, error) {
	return &confine.ConfinedArgv{Argv: req.Argv, Backend: f.name}, nil
}

type fakeNone struct{ *fakeBackend }

func (f *fakeNone) IsNone() bool { return true }

func fullCaps() model.Caps {
	return model.Caps{WriteScope: true, DenyEntries: true, DenyExec: true, ProcTree: true}
}

func TestSelectSingleCandidateDoesNotProbe(t *testing.T) {
	only := &fakeBackend{name: "bwrap", caps: fullCaps()}
	chain := NewChain(only)

	sel, err := chain.Select(context.Background(), Need{WriteScope: true}, model.FailPrefer)
	if err != nil {
		t.Fatalf("Select: %v", err)
	}
	if sel.Backend.Name() != "bwrap" || sel.Probed {
		t.Fatalf("unexpected selection: %+v", sel)
	}
	if only.probes != 0 {
		t.Fatalf("single-candidate chain must not probe, got %d probes", only.probes)
	}
}

func TestSelectProbesOnceAndCaches(t *testing.T) {
	broken := &fakeBackend{name: "bwrap", caps: fullCaps(), probeErr: errors.New("no userns")}
	working := &fakeBackend{name: "landlock", caps: fullCaps()}
	chain := NewChain(broken, working)

	for i := 0; i < 2; i++ {
		sel, err := chain.Select(context.Background(), Need{WriteScope: true}, model.FailPrefer)
		if err != nil {
			t.Fatalf("Select: %v", err)
		}
		if sel.Backend.Name() != "landlock" {
			t.Fatalf("selected %s, want landlock", sel.Backend.Name())
		}
		if !sel.Probed {
			t.Fatal("multi-candidate selection must report that it probed")
		}
		if len(sel.Degradations) != 1 || sel.Degradations[0].Code != "backend-unavailable" {
			t.Fatalf("expected a probe degradation, got %+v", sel.Degradations)
		}
	}
	if broken.probes != 1 || working.probes != 1 {
		t.Fatalf("probe counts = %d/%d, want 1/1 (verdicts must be cached)", broken.probes, working.probes)
	}

	chain.ResetProbeCache()
	if _, err := chain.Select(context.Background(), Need{WriteScope: true}, model.FailPrefer); err != nil {
		t.Fatalf("Select after reset: %v", err)
	}
	if broken.probes != 2 {
		t.Fatalf("probe count after reset = %d, want 2", broken.probes)
	}
}

func TestSelectRequireRefusesInsufficientBackend(t *testing.T) {
	weak := &fakeBackend{name: "weak", caps: model.Caps{ProcTree: true}}
	chain := NewChain(weak)

	_, err := chain.Select(context.Background(), Need{WriteScope: true, DenyEntries: true}, model.FailRequire)
	if err == nil {
		t.Fatal("require mode must refuse a backend that cannot enforce the policy")
	}
	if weak.probes != 0 {
		t.Fatalf("candidates that cannot satisfy the need must not be probed, got %d", weak.probes)
	}
}

func TestSelectPreferDegradesAndContinues(t *testing.T) {
	weak := &fakeBackend{name: "weak", caps: model.Caps{ProcTree: true}}
	strong := &fakeBackend{name: "strong", caps: fullCaps()}
	chain := NewChain(weak, strong)

	sel, err := chain.Select(context.Background(), Need{WriteScope: true}, model.FailPrefer)
	if err != nil {
		t.Fatalf("Select: %v", err)
	}
	if sel.Backend.Name() != "strong" {
		t.Fatalf("selected %s, want strong", sel.Backend.Name())
	}
	if len(sel.Degradations) != 1 || sel.Degradations[0].Code != "capability-missing" {
		t.Fatalf("expected a capability degradation, got %+v", sel.Degradations)
	}
}

func TestSelectPreferFallsBackToNoneWithGaps(t *testing.T) {
	weak := &fakeBackend{name: "weak", caps: model.Caps{ProcTree: true}}
	none := &fakeNone{&fakeBackend{name: "none"}}
	chain := NewChain(weak, none)

	sel, err := chain.Select(context.Background(), Need{WriteScope: true}, model.FailPrefer)
	if err != nil {
		t.Fatalf("Select: %v", err)
	}
	if sel.Backend.Name() != "none" {
		t.Fatalf("selected %s, want none", sel.Backend.Name())
	}
	if sel.Enforcement != model.EnforcementNone {
		t.Fatalf("enforcement = %q, want none", sel.Enforcement)
	}
	if len(sel.Gaps) == 0 {
		t.Fatal("fallback must report the missing dimensions")
	}
	if none.probes != 0 {
		t.Fatal("the none backend must never be probed")
	}
}

func TestSelectFailNonePicksNoneBackendDirectly(t *testing.T) {
	strong := &fakeBackend{name: "strong", caps: fullCaps()}
	none := &fakeNone{&fakeBackend{name: "none"}}
	chain := NewChain(strong, none)

	sel, err := chain.Select(context.Background(), Need{WriteScope: true}, model.FailNone)
	if err != nil {
		t.Fatalf("Select: %v", err)
	}
	if sel.Backend.Name() != "none" || strong.probes != 0 {
		t.Fatalf("fail mode none must select the none backend without probing, got %+v", sel)
	}
}

func TestSelectRejectsBadInput(t *testing.T) {
	if _, err := NewChain().Select(context.Background(), Need{}, model.FailPrefer); err == nil {
		t.Fatal("empty chain must be rejected")
	}
	chain := NewChain(&fakeBackend{name: "x", caps: fullCaps()})
	if _, err := chain.Select(context.Background(), Need{}, model.FailMode("bogus")); err == nil {
		t.Fatal("invalid fail mode must be rejected")
	}
}

func TestNeedMissing(t *testing.T) {
	need := Need{WriteScope: true, DenyEntries: true, DenyExec: true}
	missing := need.Missing(model.Caps{WriteScope: true})
	if len(missing) != 2 || missing[0] != "deny" || missing[1] != "deny-exec" {
		t.Fatalf("Missing = %v, want [deny deny-exec]", missing)
	}
	empty := Need{}
	if !empty.Empty() || need.Empty() {
		t.Fatal("Empty reported the wrong value")
	}
}

func TestNeedDenyDefaultIsRequired(t *testing.T) {
	need := Need{WriteScope: true, DenyDefault: true}
	missing := need.Missing(model.Caps{WriteScope: true})
	if len(missing) != 1 || missing[0] != "deny-default" {
		t.Fatalf("Missing = %v, want [deny-default]", missing)
	}
	if empty := (Need{DenyDefault: true}); empty.Empty() {
		t.Fatal("a deny-default need is not empty")
	}
}
