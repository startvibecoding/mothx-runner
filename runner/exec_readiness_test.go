package runner

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

var readinessIdentity = strings.Repeat("a", 64)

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
