package runner

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

var readinessIdentity = strings.Repeat("a", 64)

func TestManagedReadinessCLI(test *testing.T) {
	base := []string{"--managed-readiness", "--workspace", test.TempDir(), "--run-id", "run"}
	for _, sample := range []struct {
		extra []string
		want  int
	}{
		{nil, 2},
		{[]string{"--bound", "--resident"}, 2},
		{[]string{"--bound", "--ssh-target", "builder"}, 2},
		{[]string{"--bound", "--managed-readiness=/tmp/target"}, 2},
		{[]string{"--bound"}, 125},
	} {
		if code := RunExecServerCLI(test.Context(), append(base, sample.extra...), strings.NewReader(""), io.Discard, io.Discard); code != sample.want {
			test.Fatalf("%v: got %d, want %d", sample.extra, code, sample.want)
		}
	}
}

func TestManagedReadinessOnly(test *testing.T) {
	probes := 0
	server := readinessServer(test, func(context.Context) (ReadinessStatus, error) {
		probes++
		return ServiceReady, nil
	})
	server.opts.readinessOnly = true
	server.records = make(map[string]execRecord)
	server.calls = make(map[string]string)
	request := execRequest{Version: execVersion, Op: "hello", ID: "first", CallID: "call", HostIdentity: readinessIdentity, Service: "podman"}
	if _, code := server.dispatch(test.Context(), request); code != "" {
		test.Fatal(code)
	}
	for _, op := range []string{"start", "write", "status", "release", "cancel"} {
		request.Op = op
		if _, code := server.dispatch(test.Context(), request); code != "invalid_request" {
			test.Fatalf("%s: %s", op, code)
		}
	}
	request.Op = readinessOp
	for range 2 {
		if _, code := server.dispatch(test.Context(), request); code != "" || probes != 1 {
			test.Fatalf("first request: %s (%d probes)", code, probes)
		}
	}
	request.ID, request.CallID = "second", "other"
	if _, code := server.dispatch(test.Context(), request); code != "readiness_unavailable" || probes != 1 {
		test.Fatalf("second request: %s (%d probes)", code, probes)
	}
}

func TestExecReadinessProfile(test *testing.T) {
	opts := ExecServerOptions{binding: &execBinding{}, digest: "bound", Mode: ModeStandard}
	profile := ExecReadiness{HostIdentity: readinessIdentity, Podman: func(context.Context) (ReadinessStatus, error) { return ServiceReady, nil }}
	if !profile.valid(opts, "bwrap") || profile.valid(opts, "landlock") || (ExecReadiness{HostIdentity: readinessIdentity}).valid(opts, "bwrap") {
		test.Fatal("unexpected backend or service selection")
	}
	for _, mutate := range []func(*ExecServerOptions){
		func(config *ExecServerOptions) { config.binding = nil },
		func(config *ExecServerOptions) { config.digest = "" },
		func(config *ExecServerOptions) { config.Mode = ModeStrict },
		func(config *ExecServerOptions) { config.ssh = &sshProfile{} },
		func(config *ExecServerOptions) { config.resident = &execResidentPolicy{} },
	} {
		changed := opts
		mutate(&changed)
		if profile.valid(changed, "bwrap") {
			test.Fatal("unexpected profile accepted")
		}
	}
	for _, invalid := range []string{"", "docker.sock", strings.Repeat("A", 64), strings.Repeat("z", 64)} {
		profile.HostIdentity = invalid
		if profile.valid(opts, "bwrap") {
			test.Fatal("invalid identity accepted")
		}
	}
}

func readinessServer(test *testing.T, probe ReadinessProbe) *execServer {
	test.Helper()
	root := test.TempDir()
	info, err := os.Stat(root)
	if err != nil {
		test.Fatal(err)
	}
	return &execServer{root: info, opts: ExecServerOptions{Workspace: root, Readiness: &ExecReadiness{HostIdentity: readinessIdentity, Podman: probe}}}
}

func TestExecReadinessResults(test *testing.T) {
	request := execRequest{HostIdentity: readinessIdentity, Service: "podman"}
	for _, sample := range []struct {
		status    ReadinessStatus
		err       error
		wantError string
	}{
		{ServiceReady, nil, ""}, {ServiceUnreachable, nil, ""}, {ServiceAccessDenied, nil, ""}, {ServiceUnknown, nil, ""},
		{"private response", nil, "readiness_failed"}, {ServiceReady, errors.New("private error"), "readiness_failed"},
	} {
		server := readinessServer(test, func(context.Context) (ReadinessStatus, error) { return sample.status, sample.err })
		result, code := server.checkReadiness(test.Context(), request)
		if code != sample.wantError || code != "" && result != nil {
			test.Fatalf("unexpected response: %v %q", result, code)
		}
		if code == "" {
			fields := result.(map[string]ReadinessStatus)
			if len(fields) != 1 || fields["status"] != sample.status {
				test.Fatal(fields)
			}
		}
	}
	server := readinessServer(test, nil)
	server.opts.Workspace = test.TempDir()
	server.opts.Readiness.Podman = func(context.Context) (ReadinessStatus, error) { return ServiceReady, nil }
	if _, code := server.checkReadiness(test.Context(), request); code != "workspace_changed" {
		test.Fatal(code)
	}
}

func TestExecReadinessTimeout(test *testing.T) {
	server := readinessServer(test, nil)
	synctest.Test(test, func(test *testing.T) {
		release := make(chan struct{})
		defer close(release)
		server.opts.Readiness.Podman = func(context.Context) (ReadinessStatus, error) {
			<-release
			return ServiceReady, nil
		}
		request := execRequest{HostIdentity: readinessIdentity, Service: "podman"}
		start := time.Now()
		result, code := server.checkReadiness(test.Context(), request)
		if result != nil || code != "readiness_timeout" || time.Since(start) != 3*time.Second {
			test.Fatalf("unexpected timeout: %v %q", result, code)
		}
		if _, code := server.checkReadiness(test.Context(), request); code != "readiness_unavailable" {
			test.Fatal(code)
		}
	})
}
