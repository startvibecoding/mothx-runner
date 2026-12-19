package runner

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"reflect"
	"testing"
	"time"
)

func TestExecReadinessHelper(test *testing.T) {
	mode := os.Getenv("MOTHX_TEST_READINESS")
	if mode == "" {
		return
	}
	opts := ExecServerOptions{RunID: "run", Workspace: os.Getenv("MOTHX_TEST_ROOT"), Mode: ModeStandard}
	stopped := make(chan struct{})
	if mode != "disabled" {
		opts.Readiness = &ExecReadiness{HostIdentity: readinessIdentity, Docker: func(ctx context.Context) (ReadinessStatus, error) {
			fmt.Fprintln(os.Stderr, "probe")
			if mode == "disconnect" {
				<-ctx.Done()
				fmt.Fprintln(os.Stderr, ctx.Err())
				close(stopped)
			}
			return ServiceReady, nil
		}}
	}
	if err := ServeBoundExec(test.Context(), os.Getenv("MOTHX_TEST_STATE"), opts, os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if mode == "disconnect" {
		<-stopped
	}
	os.Exit(0)
}

func TestExecReadinessProcess(test *testing.T) {
	engine := newTestRunner(test)
	requireExecServer(test, engine)
	root := test.TempDir()
	binding := execBinding{Version: 1, RunID: "run", Workspace: root, Owner: readinessIdentity, Shell: "/bin/sh", CredentialMask: []string{test.TempDir()}, ParentEnv: []string{}}
	data, err := json.Marshal(binding)
	if err != nil {
		test.Fatal(err)
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(data))
	var previous string
	for _, mode := range []string{"disabled", "enabled", "disconnect"} {
		test.Run(mode, func(test *testing.T) {
			ctx, cancel := context.WithTimeout(test.Context(), 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestExecReadinessHelper$")
			cmd.Env = append(os.Environ(), "MOTHX_TEST_READINESS="+mode, "MOTHX_TEST_ROOT="+root, "MOTHX_TEST_STATE="+engine.StateDir())
			input, err := cmd.StdinPipe()
			if err != nil {
				test.Fatal(err)
			}
			output, err := cmd.StdoutPipe()
			if err != nil {
				test.Fatal(err)
			}
			events, err := cmd.StderrPipe()
			if err != nil {
				test.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				test.Fatal(err)
			}
			defer func() {
				if cmd.ProcessState == nil {
					cancel()
					_ = cmd.Wait()
				}
			}()
			encoder, decoder := json.NewEncoder(input), json.NewDecoder(output)
			monitor := bufio.NewReader(events)
			expectEvent := func(want string) {
				test.Helper()
				got, err := monitor.ReadString('\n')
				if err != nil || got != want+"\n" {
					test.Fatalf("event %q: %v, want %q", got, err, want)
				}
			}
			send := func(frame any) {
				test.Helper()
				if err := encoder.Encode(frame); err != nil {
					test.Fatal(err)
				}
			}
			receive := func(id, want string) map[string]any {
				test.Helper()
				var response execResponse
				if err := decoder.Decode(&response); err != nil {
					test.Fatal(err)
				}
				if response.Version != 1 || response.ID != id || response.Error != want || want != "" && response.Result != nil {
					test.Fatalf("want %q: %+v", want, response)
				}
				result, _ := response.Result.(map[string]any)
				return result
			}
			call := func(request execRequest, want string) map[string]any {
				test.Helper()
				send(request)
				return receive(request.ID, want)
			}
			send(binding)
			query := execRequest{Version: 1, RunID: "run", ID: "query", Op: "readiness.v1", Binding: digest, CallID: "call", Service: "docker", HostIdentity: readinessIdentity}
			call(query, "wrong_instance")
			hello := call(execRequest{Version: 1, RunID: "run", ID: "hello", Op: "hello"}, "")
			instance, _ := hello["instance"].(string)
			if instance == "" || hello["binding"] != digest {
				test.Fatal(hello)
			}
			if previous != "" {
				query.Instance = previous
				call(query, "wrong_instance")
			}
			previous = instance
			query.Instance = instance
			if mode == "disabled" {
				if _, present := hello["services"]; present {
					test.Fatal(hello)
				}
				call(query, "readiness_unavailable")
			} else {
				want := map[string]any{"hostIdentity": readinessIdentity, "queries": []any{"docker.readiness.v1"}}
				if !reflect.DeepEqual(hello["services"], want) {
					test.Fatal(hello)
				}
			}
			switch mode {
			case "enabled":
				invalid := query
				invalid.Version = 2
				call(invalid, "unsupported_version")
				invalid = query
				invalid.Op = "readiness.v2"
				call(invalid, "invalid_request")
				invalid = query
				invalid.Binding = "other"
				call(invalid, "wrong_binding")
				invalid = query
				invalid.Command = "true"
				call(invalid, "invalid_request")
				invalid = query
				invalid.CallID = ""
				call(invalid, "invalid_call")
				invalid = query
				invalid.ID, invalid.CallID, invalid.HostIdentity = "wrong", "other", "wrong"
				call(invalid, "wrong_host")
				for _, service := range []string{"podman", "unknown"} {
					invalid = query
					invalid.ID, invalid.CallID, invalid.Service = service, service, service
					call(invalid, "service_unavailable")
				}
				for range 2 {
					if result := call(query, ""); !reflect.DeepEqual(result, map[string]any{"status": "ready"}) {
						test.Fatal(result)
					}
				}
				expectEvent("probe")
				query.Service = "podman"
				call(query, "request_conflict")
				query.ID = "another"
				call(query, "call_conflict")
			case "disconnect":
				send(query)
				expectEvent("probe")
			}
			if err := input.Close(); err != nil {
				test.Fatal(err)
			}
			if mode == "disconnect" {
				receive(query.ID, "readiness_canceled")
				expectEvent("context canceled")
			}
			if extra, err := io.ReadAll(monitor); err != nil || len(extra) != 0 {
				test.Fatalf("unexpected events %q: %v", extra, err)
			}
			if err := cmd.Wait(); err != nil {
				test.Fatal(err)
			}
			assertNoHostedTasks(test, engine.StateDir())
		})
	}
}
