package openbsdunveil

import (
	"context"
	"strings"
	"testing"

	"github.com/startvibecoding/mothx-runner/internal/confine"
	"github.com/startvibecoding/mothx-runner/internal/model"
	"github.com/startvibecoding/mothx-runner/internal/policy"
)

func TestConfineBuildsAnUnveilTable(t *testing.T) {
	root := t.TempDir()
	ir, err := policy.Normalize(policy.Input{
		Mode:           model.ModeStandard,
		WorkspaceRoots: []string{root},
	})
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	deny := []policy.DenyEntry{
		{Path: root + "/readonly", Disposition: policy.DispReadOnly},
		{Path: root + "/masked", Disposition: policy.DispMask},
		{Path: root + "/binary", Disposition: policy.DispDenyExec},
	}
	b := New("")
	conf, err := b.Confine(context.Background(), confine.Request{
		IR:   ir,
		Deny: deny,
		Argv: []string{"/bin/sh"},
	})
	if err != nil {
		t.Fatalf("Confine: %v", err)
	}
	if conf.Enforcement != model.EnforcementPartial {
		t.Fatalf("enforcement = %q, want partial", conf.Enforcement)
	}
	if len(conf.Gaps) != 1 || conf.Gaps[0] != "hardlink-alias" {
		t.Fatalf("gaps = %v", conf.Gaps)
	}
	if conf.Shim == nil || len(conf.Shim.Unveil) == 0 {
		t.Fatal("OpenBSD backend must contribute an unveil shim spec")
	}
	if err := conf.Shim.Validate(); err != nil {
		t.Fatalf("spec does not validate: %v", err)
	}
	if !strings.Contains(conf.Shim.Pledge, "inet") {
		t.Fatalf("pledge promises %q must include inet", conf.Shim.Pledge)
	}
	if conf.Shim.Unveil[0].Path != "/" || conf.Shim.Unveil[0].Permissions != "rx" {
		t.Fatalf("base unveil rule = %+v", conf.Shim.Unveil[0])
	}
	if len(conf.Shim.Unveil) != 2+len(deny) {
		t.Fatalf("unveil rules = %v", conf.Shim.Unveil)
	}
	last := conf.Shim.Unveil[len(conf.Shim.Unveil)-3:]
	for i, want := range []string{"rx", "", "r"} {
		if last[i].Permissions != want {
			t.Fatalf("rule %d = %+v, want permissions %q", i, last[i], want)
		}
	}
}

func TestCaps(t *testing.T) {
	caps := New("").Caps()
	if !caps.WriteScope || !caps.DenyEntries || !caps.DenyExec || caps.ProcTree {
		t.Fatalf("caps = %+v", caps)
	}
}

func TestFailureRulesIgnoreAnExecDenial(t *testing.T) {
	denial := "mothx-runner/shim: permission denied\n"
	for _, rule := range runnerFailureRules() {
		if strings.Contains(denial, rule.Match) {
			t.Fatalf("policy denial matched failure rule %q", rule.Match)
		}
	}
	for _, failure := range []string{
		"mothx-runner/shim: unveil /tmp/x: permission denied\n",
		"mothx-runner/shim: unveil block: permission denied\n",
		"mothx-runner/shim: pledge: invalid argument\n",
		"mothx-runner/shim: setrlimit nofile: invalid argument\n",
		"mothx-runner/shim: resource \"as\" is not supported on openbsd\n",
	} {
		matched := false
		for _, rule := range runnerFailureRules() {
			if strings.Contains(failure, rule.Match) {
				matched = true
				break
			}
		}
		if !matched {
			t.Fatalf("launcher failure was not recognised: %q", failure)
		}
	}
}
