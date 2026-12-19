package runner

import (
	"context"
	"slices"
	"strings"
	"testing"
)

func TestDoctorReportsBackendsAndShells(t *testing.T) {
	r := newTestRunner(t)

	report, err := r.Doctor(context.Background())
	if err != nil {
		t.Fatalf("Doctor: %v", err)
	}
	if len(report.Backends) == 0 {
		t.Fatal("doctor must report the backend chain")
	}
	if len(report.ShellCandidates) == 0 {
		t.Fatal("doctor must report the shell candidates")
	}
	if report.SelectedShell == "" {
		t.Fatal("doctor must report the selected shell")
	}
	if report.GOOS == "" || report.StateDir == "" {
		t.Fatalf("report is missing host information: %+v", report)
	}

	var sawNone bool
	for _, backend := range report.Backends {
		if backend.Name == "none" {
			sawNone = true
		}
	}
	if !sawNone {
		t.Fatal("the chain must always end with the none backend")
	}

	var notes strings.Builder
	for _, note := range report.Notes {
		notes.WriteString(note)
	}
	if !strings.Contains(notes.String(), "network") {
		t.Fatal("doctor must state that the network is not isolated")
	}
}

func TestDoctorSDKJobs(t *testing.T) {
	engine := newTestRunner(t)
	report, err := engine.Doctor(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	jobs := report.SDKJobs
	if !slices.Equal(jobs.Scopes, []Scope{ScopeCommand, ScopeProcess}) || !jobs.StdinPipe || !jobs.StreamOutput || !jobs.SeparateStderr || !jobs.Wait || !jobs.Cancel || jobs.PTY {
		t.Fatalf("unexpected capabilities: %+v", jobs)
	}
	jobs.Scopes[0] = ScopeSession
	if SDKJobCapabilities().Scopes[0] != ScopeCommand {
		t.Fatal("doctor report mutated the runtime scopes")
	}
}

func TestSelftestHasNoFailures(t *testing.T) {
	r := newTestRunner(t)

	report, err := r.Selftest(context.Background())
	if err != nil {
		t.Fatalf("Selftest: %v", err)
	}
	if len(report.Cases) == 0 {
		t.Fatal("the escape suite must contain cases")
	}
	if report.Failed > 0 {
		for _, c := range report.Cases {
			if c.Status == StatusFail {
				t.Errorf("case %s failed: %s", c.Name, c.Detail)
			}
		}
		t.Fatalf("%d case(s) failed", report.Failed)
	}
	if report.Passed == 0 && report.Skipped == 0 {
		t.Fatal("the suite produced no results")
	}
}
