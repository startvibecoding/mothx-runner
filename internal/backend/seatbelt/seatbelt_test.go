package seatbelt

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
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

func TestBuildProfileUsesParametersInsteadOfInlinePaths(t *testing.T) {
	root := t.TempDir()
	ir := mustIR(t, policy.Input{Mode: model.ModeStandard, WorkspaceRoots: []string{root}})

	profile, params, err := buildProfile(ir, nil, "tag-123")
	if err != nil {
		t.Fatalf("buildProfile: %v", err)
	}

	if strings.Contains(profile, root) {
		t.Fatalf("paths must not be interpolated into the profile:\n%s", profile)
	}
	if len(params) != 1 || !strings.HasPrefix(params[0], "W0=") {
		t.Fatalf("params = %v, want a single W0 entry", params)
	}
	if !strings.Contains(profile, `(allow file-write* (subpath (param "W0")))`) {
		t.Fatalf("writable root rule missing:\n%s", profile)
	}
	if !strings.Contains(profile, "; mothx-runner tag: tag-123") {
		t.Fatalf("attribution tag missing:\n%s", profile)
	}
}

func TestBuildProfileRuleOrder(t *testing.T) {
	root := t.TempDir()
	ir := mustIR(t, policy.Input{Mode: model.ModeStandard, WorkspaceRoots: []string{root}})

	deny := []policy.DenyEntry{
		{Path: filepath.Join(root, ".git", "config"), Disposition: policy.DispReadOnly},
		{Path: filepath.Join(root, "sock"), Disposition: policy.DispMask},
		{Path: filepath.Join(root, "docker"), Disposition: policy.DispDenyExec},
	}

	profile, _, err := buildProfile(ir, deny, "")
	if err != nil {
		t.Fatalf("buildProfile: %v", err)
	}

	globalDeny := strings.Index(profile, "(deny file-write*)")
	rootAllow := strings.Index(profile, "(allow file-write* (subpath")
	readOnlyDeny := strings.Index(profile, "(deny file-write* (subpath")
	maskDeny := strings.Index(profile, "(deny file-read* file-write* (subpath")
	execDeny := strings.Index(profile, "(deny process-exec (literal")

	for name, index := range map[string]int{
		"global write deny": globalDeny,
		"root allow":        rootAllow,
		"read-only deny":    readOnlyDeny,
		"mask deny":         maskDeny,
		"deny-exec":         execDeny,
	} {
		if index < 0 {
			t.Fatalf("%s rule missing:\n%s", name, profile)
		}
	}
	if !(globalDeny < rootAllow && rootAllow < readOnlyDeny && readOnlyDeny < maskDeny && maskDeny < execDeny) {
		t.Fatalf("rules must be emitted in evaluation order:\n%s", profile)
	}
}

func TestConfineRefusesOffMacOS(t *testing.T) {
	if runtime.GOOS == "darwin" {
		t.Skip("this test asserts the off-platform guard")
	}
	root := t.TempDir()
	ir := mustIR(t, policy.Input{Mode: model.ModeStandard, WorkspaceRoots: []string{root}})

	b := New()
	if err := b.Probe(context.Background()); err == nil {
		t.Fatal("probing off macOS must fail")
	}
	if _, err := b.Confine(context.Background(), confine.Request{IR: ir, Argv: []string{"/bin/true"}}); err == nil {
		t.Fatal("confining off macOS must fail")
	}
}

func TestConfineRejectsNoneMode(t *testing.T) {
	root := t.TempDir()
	ir := mustIR(t, policy.Input{Mode: model.ModeNone, WorkspaceRoots: []string{root}})
	if _, err := New().Confine(context.Background(), confine.Request{IR: ir, Argv: []string{"/bin/true"}}); err == nil {
		t.Fatal("the seatbelt backend must refuse mode none")
	}
}

func TestCapsAndName(t *testing.T) {
	b := New()
	if b.Name() != "sandbox-exec" {
		t.Fatalf("name = %q", b.Name())
	}
	caps := b.Caps()
	if !caps.WriteScope || !caps.DenyEntries || !caps.DenyExec {
		t.Fatalf("caps = %+v, want write scope, deny entries and deny-exec", caps)
	}
	if caps.ProcTree {
		t.Fatal("seatbelt has no pid namespace and must not claim process-tree containment")
	}
}

func TestProfilesEscapeNothingBecausePathsAreParameters(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows filenames cannot contain a double quote")
	}
	// A path containing quotes and backslashes must survive because it is
	// passed with -D instead of being interpolated into the profile.
	root := t.TempDir()
	weird := filepath.Join(root, `we"ird\dir`)
	if err := os.MkdirAll(weird, 0o755); err != nil {
		t.Fatal(err)
	}

	ir := mustIR(t, policy.Input{Mode: model.ModeStandard, WorkspaceRoots: []string{weird}})
	profile, params, err := buildProfile(ir, nil, "")
	if err != nil {
		t.Fatalf("buildProfile: %v", err)
	}
	if strings.Contains(profile, `"ird`) {
		t.Fatalf("the raw path leaked into the profile:\n%s", profile)
	}
	if len(params) != 1 || !strings.Contains(params[0], weird) {
		t.Fatalf("params = %v, want the raw path as a parameter", params)
	}
}
