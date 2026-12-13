package shim

import (
	"strings"
	"testing"
)

func TestSpecRoundTrip(t *testing.T) {
	spec := Spec{
		RLimits: []RLimit{
			{Resource: "nofile", Soft: 64, Hard: 64},
			{Resource: "fsize", Soft: 1024, Hard: 2048},
		},
		NoNewPrivs: true,
	}

	encoded, err := spec.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	decoded, err := Decode(encoded)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if len(decoded.RLimits) != 2 || !decoded.NoNewPrivs {
		t.Fatalf("round trip lost data: %+v", decoded)
	}
	if decoded.RLimits[1].Hard != 2048 {
		t.Fatalf("hard limit lost: %+v", decoded.RLimits[1])
	}
}

func TestSpecValidation(t *testing.T) {
	if err := (Spec{RLimits: []RLimit{{Resource: "bogus", Soft: 1, Hard: 1}}}).Validate(); err == nil {
		t.Error("an unknown resource must be rejected")
	}
	if err := (Spec{RLimits: []RLimit{{Resource: "nofile", Soft: 10, Hard: 5}}}).Validate(); err == nil {
		t.Error("a soft limit above the hard limit must be rejected")
	}
	if err := (Spec{}).Validate(); err != nil {
		t.Errorf("an empty spec must validate: %v", err)
	}
	if !(Spec{}).Empty() {
		t.Error("an empty spec must report Empty")
	}
	if (Spec{RLimits: []RLimit{{Resource: "cpu", Soft: 1, Hard: 1}}}).Empty() {
		t.Error("a spec with limits is not empty")
	}
}

func TestDecodeEmptyString(t *testing.T) {
	spec, err := Decode("")
	if err != nil || !spec.Empty() {
		t.Fatalf("Decode(\"\") = %+v, %v", spec, err)
	}
}

func TestDecodeRejectsGarbage(t *testing.T) {
	if _, err := Decode("not json"); err == nil {
		t.Error("garbage must be rejected")
	}
}

func TestWrapBuildsHelperArgv(t *testing.T) {
	spec := Spec{RLimits: []RLimit{{Resource: "nofile", Soft: 64, Hard: 64}}}
	argv, err := Wrap("/usr/bin/mothx-runner", spec, []string{"/bin/sh", "-c", "echo hi"})
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}
	want := []string{"/usr/bin/mothx-runner", "shim", "--", "/bin/sh", "-c", "echo hi"}
	if len(argv) != len(want) {
		t.Fatalf("argv = %v, want %v", argv, want)
	}
	for i := range want {
		if argv[i] != want[i] {
			t.Fatalf("argv = %v, want %v", argv, want)
		}
	}

	if _, err := Wrap("", spec, []string{"/bin/true"}); err == nil {
		t.Error("a missing helper must be rejected")
	}
	if _, err := Wrap("/usr/bin/mothx-runner", spec, nil); err == nil {
		t.Error("an empty target must be rejected")
	}
	if _, err := Wrap("/usr/bin/mothx-runner", Spec{RLimits: []RLimit{{Resource: "bogus"}}}, []string{"/bin/true"}); err == nil {
		t.Error("an invalid spec must be rejected")
	}
}

func TestCleanEnvRemovesTheSpecVariable(t *testing.T) {
	env := []string{"PATH=/usr/bin", SpecEnv + "={\"rlimits\":[]}", "HOME=/home/u"}
	cleaned := CleanEnv(env)

	for _, entry := range cleaned {
		if strings.HasPrefix(entry, SpecEnv+"=") {
			t.Fatalf("the spec variable survived: %v", cleaned)
		}
	}
	if len(cleaned) != 2 {
		t.Fatalf("cleaned = %v, want two entries", cleaned)
	}
}

func TestApplyEmptySpecIsANoOp(t *testing.T) {
	if err := Apply(Spec{}); err != nil {
		t.Fatalf("an empty spec must not touch the process: %v", err)
	}
}

func TestApplyRejectsInvalidSpec(t *testing.T) {
	if err := Apply(Spec{RLimits: []RLimit{{Resource: "bogus", Soft: 1, Hard: 1}}}); err == nil {
		t.Fatal("an invalid spec must be rejected before touching limits")
	}
}
