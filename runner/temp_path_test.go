package runner

import (
	"path/filepath"
	"testing"
)

func TestTaskTempPath(t *testing.T) {
	scratch := t.TempDir()

	// bwrap mounts the task scratch at /tmp.
	got, err := taskTempPath("linux", "bwrap", scratch, "abc", false)
	if err != nil {
		t.Fatalf("linux bwrap serial: %v", err)
	}
	if got != scratchMount {
		t.Fatalf("linux bwrap serial = %q, want %q", got, scratchMount)
	}

	got, err = taskTempPath("linux", "bwrap", scratch, "abc", true)
	if err != nil {
		t.Fatalf("linux bwrap concurrent: %v", err)
	}
	if got != filepath.Join(scratchMount, "cmd-abc") {
		t.Fatalf("linux bwrap concurrent = %q", got)
	}

	// Backends without a mount namespace name the host scratch path.
	for _, tc := range []struct{ goos, backend string }{
		{"windows", "windows-token"},
		{"darwin", "sandbox-exec"},
		{"linux", "landlock"},
		{"linux", "none"},
	} {
		got, err := taskTempPath(tc.goos, tc.backend, scratch, "abc", false)
		if err != nil {
			t.Fatalf("%s/%s serial: %v", tc.goos, tc.backend, err)
		}
		if got != scratch {
			t.Fatalf("%s/%s serial = %q, want %q", tc.goos, tc.backend, got, scratch)
		}

		got, err = taskTempPath(tc.goos, tc.backend, scratch, "abc", true)
		if err != nil {
			t.Fatalf("%s/%s concurrent: %v", tc.goos, tc.backend, err)
		}
		if got != filepath.Join(scratch, "cmd-abc") {
			t.Fatalf("%s/%s concurrent = %q", tc.goos, tc.backend, got)
		}
	}

	// Without a scratch directory a host-path TMPDIR fails closed.
	for _, tc := range []struct{ goos, backend string }{
		{"windows", "windows-token"},
		{"darwin", "sandbox-exec"},
		{"linux", "landlock"},
	} {
		if _, err := taskTempPath(tc.goos, tc.backend, "", "abc", false); err == nil {
			t.Fatalf("%s/%s without a scratch directory must fail closed", tc.goos, tc.backend)
		}
	}
}
