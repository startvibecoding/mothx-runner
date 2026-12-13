package winsid

import (
	"strings"
	"testing"
)

func TestDeriveIsStableAndCaseFolds(t *testing.T) {
	dir := t.TempDir()
	a, err := Derive(dir, KindWrite)
	if err != nil {
		t.Fatalf("Derive: %v", err)
	}
	// Upper-casing exercises the case-folding used for case-insensitive
	// Windows paths. The cleaned/lower-cased form must hash identically.
	upper := strings.ToUpper(dir) + "/"
	b, err := Derive(upper, KindWrite)
	if err != nil {
		t.Fatalf("Derive upper: %v", err)
	}
	if a != b {
		t.Fatalf("case/clean variants produced different SIDs: %q vs %q", a, b)
	}
	if !strings.HasPrefix(a, "S-1-4-1-") {
		t.Fatalf("write SID = %q, want S-1-4-1-<hash>", a)
	}
	if err := Validate(a); err != nil {
		t.Fatalf("Validate(%q): %v", a, err)
	}
}

func TestDeriveSeparatesKinds(t *testing.T) {
	dir := t.TempDir()
	write, err := Derive(dir, KindWrite)
	if err != nil {
		t.Fatalf("Derive: %v", err)
	}
	scratch, err := Derive(dir, KindScratch)
	if err != nil {
		t.Fatalf("Derive: %v", err)
	}
	if write == scratch {
		t.Fatalf("write and scratch SIDs must differ, both were %q", write)
	}
}

func TestDeriveRejectsRelativePaths(t *testing.T) {
	if _, err := Derive("relative/path", KindWrite); err == nil {
		t.Fatal("relative path must be rejected")
	}
	if _, err := Derive("", KindWrite); err == nil {
		t.Fatal("empty path must be rejected")
	}
}

func TestValidateRejectsMalformedSIDs(t *testing.T) {
	cases := []string{
		"",
		"S-1-5-21-1-2-3",
		"S-1-4-1",
		"S-1-4-3-123",
		"S-1-4-1-0",
		"S-1-4-1-abc",
	}
	for _, sid := range cases {
		if err := Validate(sid); err == nil {
			t.Errorf("Validate(%q) = nil, want error", sid)
		}
	}
}
