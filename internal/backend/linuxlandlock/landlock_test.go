//go:build linux

package linuxlandlock

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/startvibecoding/mothx-runner/internal/confine"
	"github.com/startvibecoding/mothx-runner/internal/model"
	"github.com/startvibecoding/mothx-runner/internal/policy"
)

func mustIR(t *testing.T, in policy.Input) *policy.IR {
	t.Helper()
	ir, err := policy.Normalize(in)
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	return ir
}

func TestCapsDoNotClaimDenyEntries(t *testing.T) {
	b := New("")
	if b.Name() != "landlock" {
		t.Fatalf("name = %q", b.Name())
	}
	caps := b.Caps()
	if !caps.WriteScope || !caps.ProcTree {
		t.Fatalf("caps = %+v, want write scope and process-tree containment", caps)
	}
	if caps.DenyEntries || caps.DenyExec {
		t.Fatalf("landlock cannot carve read-only holes; caps must not claim it: %+v", caps)
	}
}

func TestConfineHandsRestrictionsToTheShim(t *testing.T) {
	root := t.TempDir()
	scratch := t.TempDir()
	ir := mustIR(t, policy.Input{
		Mode:           model.ModeStandard,
		WorkspaceRoots: []string{root},
		ScratchDir:     scratch,
	})

	b := New("")
	conf, err := b.Confine(context.Background(), confine.Request{
		IR:   ir,
		Argv: []string{"/bin/sh", "-c", "true"},
		Tag:  "tag-1",
	})
	if err != nil {
		t.Fatalf("Confine: %v", err)
	}

	if conf.Backend != "landlock" || conf.Tag != "tag-1" {
		t.Fatalf("metadata = %+v", conf)
	}
	if len(conf.Argv) != 3 || conf.Argv[0] != "/bin/sh" {
		t.Fatalf("landlock must not wrap the argv itself, got %v", conf.Argv)
	}
	if conf.Shim == nil || conf.Shim.Landlock == nil {
		t.Fatalf("shim spec missing: %+v", conf.Shim)
	}
	if len(conf.Shim.Landlock.WriteRoots) != 2 {
		t.Fatalf("write roots = %v, want root + scratch", conf.Shim.Landlock.WriteRoots)
	}
	if conf.Enforcement != model.EnforcementFull {
		t.Fatalf("enforcement = %q, want full without deny entries", conf.Enforcement)
	}
}

func TestConfineReportsTheDenyGap(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, ".git", "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".git", "config"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	ir := mustIR(t, policy.Input{Mode: model.ModeStandard, WorkspaceRoots: []string{root}})

	deny, _ := policy.ForcedDeny(ir)
	if len(deny) == 0 {
		t.Fatal("the test needs a non-empty forced deny set")
	}

	conf, err := New("").Confine(context.Background(), confine.Request{IR: ir, Deny: deny, Argv: []string{"/bin/true"}})
	if err != nil {
		t.Fatalf("Confine: %v", err)
	}
	if conf.Enforcement != model.EnforcementPartial {
		t.Fatalf("enforcement = %q, want partial", conf.Enforcement)
	}
	if len(conf.Gaps) != 1 || conf.Gaps[0] != "deny-entries" {
		t.Fatalf("gaps = %v", conf.Gaps)
	}
	if len(conf.Degradations) == 0 || conf.Degradations[0].Code != "landlock-deny-carveout" {
		t.Fatalf("degradations = %+v", conf.Degradations)
	}
}

func TestConfineRefusesNoneModeAndRoot(t *testing.T) {
	root := t.TempDir()
	none := mustIR(t, policy.Input{Mode: model.ModeNone, WorkspaceRoots: []string{root}})
	if _, err := New("").Confine(context.Background(), confine.Request{IR: none, Argv: []string{"/bin/true"}}); err == nil {
		t.Fatal("mode none must be refused")
	}

	if _, err := New("").Confine(context.Background(), confine.Request{
		IR:   &policy.IR{Mode: model.ModeStandard, WorkspaceRoots: []string{"/"}, TaskCwd: "/"},
		Argv: []string{"/bin/true"},
	}); err == nil {
		t.Fatal("a writable filesystem root must be refused")
	}
}

func TestMissingWritablePathIsRejected(t *testing.T) {
	root := t.TempDir()
	missing := filepath.Join(root, "missing")
	ir := mustIR(t, policy.Input{
		Mode:           model.ModeStandard,
		WorkspaceRoots: []string{root},
		ExtraWritable:  []string{missing},
	})
	if _, err := New("").Confine(context.Background(), confine.Request{IR: ir, Argv: []string{"/bin/true"}}); err == nil {
		t.Fatal("a missing writable path must be reported")
	}
}

func TestProbeNeedsAHelper(t *testing.T) {
	b := New(filepath.Join(t.TempDir(), "no-helper"))
	if err := b.Probe(context.Background()); err == nil {
		t.Fatal("a missing helper must fail the probe")
	}
}
