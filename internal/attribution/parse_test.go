package attribution

import (
	"testing"
	"time"
)

func TestParseKernelDenial(t *testing.T) {
	line := `2026-12-14 15:14:04.295 E  kernel[0:3b1df3] (Sandbox) Sandbox: zsh(83654) deny(1) file-write-create /private/tmp/x`
	ev, ok := parseEvent(line)
	if !ok {
		t.Fatalf("line was not parsed: %q", line)
	}
	if ev.PID != 83654 || ev.Operation != "file-write-create" || ev.Path != "/private/tmp/x" {
		t.Fatalf("event = %+v", ev)
	}
	if ev.Time.IsZero() || ev.Time.Year() != 2026 {
		t.Fatalf("time = %v", ev.Time)
	}
}

func TestParseProcessNameWithSpacesAndParentheses(t *testing.T) {
	line := `2026-12-14 15:11:43.208 E  kernel[0:16aefc] (Sandbox) Sandbox: Lark Helper (Renderer)(36684) deny(1) process-info-pidfdinfo children [Lark Helper (Renderer)(36621)]`
	ev, ok := parseEvent(line)
	if !ok {
		t.Fatalf("line was not parsed: %q", line)
	}
	if ev.PID != 36684 || ev.Operation != "process-info-pidfdinfo" {
		t.Fatalf("event = %+v", ev)
	}
	if ev.Path != "" {
		t.Fatalf("non-path operation got path %q", ev.Path)
	}
}

func TestParseIgnoresUnrelatedAndDuplicateLines(t *testing.T) {
	for _, line := range []string{
		`Filtering the log data using "process == "kernel""`,
		`Timestamp               Ty Process[PID:TID]`,
		`2026-12-14 15:11:43.208 E  kernel[0:16aefc] (Sandbox) 3 duplicate reports for Sandbox: deleted(68651) deny(1) iokit-open-user-client AppleKeyStoreUserClient`,
		`2026-12-14 15:14:05.518 Df log[83658:3b1e08] [com.apple.log:] log run noninteractively`,
	} {
		if _, ok := parseEvent(line); ok {
			t.Fatalf("unexpected parse: %q", line)
		}
	}
}

func TestBenignShellStartupDenialsAreFiltered(t *testing.T) {
	for _, tc := range []struct{ op, path string }{
		{"file-write-data", "/dev/dtracehelper"},
		{"file-write-data", "/dev/tty"},
	} {
		if !benignDenial(tc.op, tc.path) {
			t.Fatalf("%s %s must be filtered", tc.op, tc.path)
		}
	}
	for _, tc := range []struct{ op, path string }{
		{"file-write-create", "/private/tmp/x"},
		{"file-write-data", "/etc/hosts"},
		{"file-ioctl", "/dev/tty"},
	} {
		if benignDenial(tc.op, tc.path) {
			t.Fatalf("%s %s must not be filtered", tc.op, tc.path)
		}
	}
}

func TestReportStatuses(t *testing.T) {
	if StatusOK != "ok" || StatusFailed != "failed" || StatusUnavailable != "unavailable" {
		t.Fatal("status values drifted from the public contract")
	}
}

func TestViolationTimeIsLocal(t *testing.T) {
	line := `2026-12-14 15:14:04.295 E  kernel[0:1] (Sandbox) Sandbox: zsh(1) deny(1) file-write-create /private/tmp/x`
	ev, ok := parseEvent(line)
	if !ok {
		t.Fatal("parse failed")
	}
	if ev.Time.Location() != time.Local {
		t.Fatalf("location = %v, want local", ev.Time.Location())
	}
}
