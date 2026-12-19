package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/startvibecoding/mothx-runner/runner"
)

func TestExecServerUsage(t *testing.T) {
	for _, args := range [][]string{
		{"exec-server"}, {"exec-server", "--workspace", t.TempDir()},
		{"exec-server", "--workspace", t.TempDir(), "--ssh-target", "build@lab", "--bound"},
		{"exec-server", "--workspace", t.TempDir(), "--ssh-target", "build@lab", "--run-id", "other"},
		{"exec-server", "--workspace", t.TempDir(), "--ssh-target", "build@lab", "--state-dir", t.TempDir()},
		{"exec-server", "--resident", "--workspace", t.TempDir(), "--ssh-target", "build@lab", "--state-dir", t.TempDir()},
		{"exec-server", "--resident", "--workspace", t.TempDir(), "--ssh-target", "build@lab", "--mode", "strict"},
		{"exec-server", "--resident", "--workspace", t.TempDir()},
		{"exec-server", "--resident", "--workspace", t.TempDir(), "--state-dir", t.TempDir(), "--run-id", "run"},
		{"exec-server", "--resident", "--workspace", t.TempDir(), "--state-dir", t.TempDir(), "--bound"},
		{"exec-server", "--resident", "--workspace", t.TempDir(), "--state-dir", t.TempDir(), "--mode", "strict"},
		{"exec-server", "--workspace", t.TempDir(), "--run-id", "run", "--mode", "none"},
		{"exec-server", "--workspace", t.TempDir(), "--run-id", "run", "--bound", "--mode", "strict"},
	} {
		var output, diagnostic strings.Builder
		if code := run(args, strings.NewReader(""), &output, &diagnostic); code != exitUsage || output.Len() != 0 || diagnostic.Len() == 0 {
			t.Fatalf("%v: code=%d, stdout=%q stderr=%q", args, code, output.String(), diagnostic.String())
		}
	}
}

func TestExecServerStreams(test *testing.T) {
	for _, scenario := range []struct {
		args []string
		code int
	}{
		{[]string{"exec-server", "--help"}, exitOK},
		{[]string{"exec-server", "--unknown"}, exitUsage},
		{[]string{"exec-server", "--bound", "--workspace", test.TempDir(), "--run-id", "run"}, exitRunnerError},
	} {
		var output, diagnostic strings.Builder
		code := run(scenario.args, strings.NewReader(""), &output, &diagnostic)
		if code != scenario.code || output.Len() != 0 || diagnostic.Len() == 0 {
			test.Fatalf("%v: code=%d stdout=%q stderr=%q", scenario.args, code, output.String(), diagnostic.String())
		}
	}
}

func TestDoctorTextSDKJobs(t *testing.T) {
	var output strings.Builder
	writeDoctorText(&output, &runner.DoctorReport{SDKJobs: runner.SDKJobCapabilities()})
	for _, field := range []string{"scopes=[command process]", "stdin-pipe=true", "stream-output=true", "pty=false"} {
		if !strings.Contains(output.String(), field) {
			t.Errorf("doctor missing %q: %s", field, output.String())
		}
	}
}

func TestReadRequestValidation(t *testing.T) {
	cases := []struct {
		name    string
		payload string
		wantErr string
	}{
		{
			name:    "missing roots",
			payload: `{"policy":{"mode":"standard"},"command":"echo hi"}`,
			wantErr: "workspace root",
		},
		{
			name:    "missing command",
			payload: `{"policy":{"workspaceRoots":["/tmp"],"mode":"standard"}}`,
			wantErr: "command, an argv or a virtual command",
		},
		{
			name:    "malformed json",
			payload: `{`,
			wantErr: "parse request",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := readRequest("-", strings.NewReader(tc.payload))
			if err == nil {
				t.Fatal("expected an error")
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not mention %q", err, tc.wantErr)
			}
		})
	}
}

func TestReadRequestAcceptsAValidRequest(t *testing.T) {
	payload := `{"policy":{"workspaceRoots":["/tmp"],"mode":"standard"},"command":"echo hi","limits":{"timeout":"5s","maxOutput":1024,"maxOpenFiles":64}}`
	req, err := readRequest("-", strings.NewReader(payload))
	if err != nil {
		t.Fatalf("readRequest: %v", err)
	}
	if req.Command != "echo hi" || req.Limits == nil {
		t.Fatalf("unexpected request: %+v", req)
	}
	if len(req.Policy.WorkspaceRoots) != 1 {
		t.Fatalf("policy = %+v", req.Policy)
	}

	limits, err := buildLimits(req.Limits)
	if err != nil {
		t.Fatalf("buildLimits: %v", err)
	}
	if limits.Timeout != 5*time.Second || limits.MaxOutput != 1024 || limits.MaxOpenFiles != 64 {
		t.Fatalf("limits = %+v", limits)
	}
}

func TestBuildLimitsRejectsBadDurations(t *testing.T) {
	if _, err := buildLimits(&cliLimits{Timeout: "nope"}); err == nil {
		t.Error("an invalid timeout must be rejected")
	}
	if _, err := buildLimits(&cliLimits{CPUTime: "nope"}); err == nil {
		t.Error("an invalid cpuTime must be rejected")
	}
	limits, err := buildLimits(nil)
	if err != nil || limits.Timeout != 0 {
		t.Fatalf("a missing limits object must produce zero limits: %+v, %v", limits, err)
	}
}

func TestNewExecOutputEmitsTextAndFallsBackToBase64(t *testing.T) {
	result := &runner.Result{
		ExitCode: 0,
		Reason:   runner.TermExited,
		Stdout:   []byte("hello\n"),
		Stderr:   []byte{0xff, 0xfe},
		Duration: 1500 * time.Millisecond,
		Backend:  "bwrap",
		Mode:     runner.ModeStandard,
		Network:  runner.NetworkNotIsolated,
	}

	out := newExecOutput(result)
	if out.Stdout != "hello\n" {
		t.Fatalf("stdout = %q, want the decoded text", out.Stdout)
	}
	if out.StdoutBase64 != "" {
		t.Fatal("valid UTF-8 must not be base64 encoded")
	}
	if out.Stderr != "" || out.StderrBase64 == "" {
		t.Fatalf("non-UTF-8 stderr must use the base64 field, got %+v", out)
	}
	if out.DurationMs != 1500 {
		t.Fatalf("durationMs = %d, want 1500", out.DurationMs)
	}

	encoded, err := json.Marshal(out)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(encoded), `"stdout":"hello\n"`) {
		t.Fatalf("json = %s", encoded)
	}
}

func TestRunRejectsUnknownCommand(t *testing.T) {
	var stdout, stderr strings.Builder
	code := run([]string{"nope"}, strings.NewReader(""), &stdout, &stderr)
	if code != exitUsage {
		t.Fatalf("exit code = %d, want %d", code, exitUsage)
	}
	if !strings.Contains(stderr.String(), "unknown command") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

func TestRunVersion(t *testing.T) {
	var stdout, stderr strings.Builder
	if code := run([]string{"version"}, strings.NewReader(""), &stdout, &stderr); code != exitOK {
		t.Fatalf("exit code = %d", code)
	}
	if !strings.Contains(stdout.String(), "mothx-runner") {
		t.Fatalf("stdout = %q", stdout.String())
	}
}

func TestRunHelpExitsZero(t *testing.T) {
	var stdout, stderr strings.Builder
	if code := run([]string{"help"}, strings.NewReader(""), &stdout, &stderr); code != exitOK {
		t.Fatalf("exit code = %d", code)
	}
	if !strings.Contains(stdout.String(), "mothx-runner exec") {
		t.Fatalf("usage missing from %q", stdout.String())
	}
}
