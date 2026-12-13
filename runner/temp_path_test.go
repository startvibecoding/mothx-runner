package runner

import (
	"path/filepath"
	"testing"
)

func TestTaskTempPath(t *testing.T) {
	scratch := t.TempDir()

	got, err := taskTempPath("linux", scratch, "abc", false)
	if err != nil {
		t.Fatalf("linux serial: %v", err)
	}
	if got != scratchMount {
		t.Fatalf("linux serial = %q, want %q", got, scratchMount)
	}

	got, err = taskTempPath("linux", scratch, "abc", true)
	if err != nil {
		t.Fatalf("linux concurrent: %v", err)
	}
	if got != filepath.Join(scratchMount, "cmd-abc") {
		t.Fatalf("linux concurrent = %q", got)
	}

	got, err = taskTempPath("windows", scratch, "abc", false)
	if err != nil {
		t.Fatalf("windows serial: %v", err)
	}
	if got != scratch {
		t.Fatalf("windows serial = %q, want %q", got, scratch)
	}

	got, err = taskTempPath("windows", scratch, "abc", true)
	if err != nil {
		t.Fatalf("windows concurrent: %v", err)
	}
	if got != filepath.Join(scratch, "cmd-abc") {
		t.Fatalf("windows concurrent = %q", got)
	}

	if _, err := taskTempPath("windows", "", "abc", false); err == nil {
		t.Fatal("windows without a scratch directory must fail closed")
	}
}
