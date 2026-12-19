package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestExecServerFrame(t *testing.T) {
	for _, frame := range []string{
		`{"id":"x","op":"hello","op":"start"}`,
		`{"id":"x","op":"start","mode":"none"}`,
		`{"id":"x","op":"start","workDir":null}`,
		`{"id":"x","op":"start","env":{"KEY":"value"}}`,
		`{"id":"x","op":"start","escalation":false}`,
		`{"id":"x","op":"hello","instance":"fake"}`,
		`{"id":"x","op":"status","command":"ignored"}`,
		`{"id":"x","op":"status","pid":1}`,
		`{"id":"x","op":"write","Text":"bad field"}`,
		`{"id":"x","op":"read","cursor":1.5}`,
		`{"id":"x","op":"hello"} {}`,
	} {
		if _, ok := decodeExecRequest([]byte(frame)); ok {
			t.Errorf("accepted %s", frame)
		}
	}
}

func TestExecServerRejectsInvalidPolicy(t *testing.T) {
	engine := newTestRunner(t)
	root := t.TempDir()
	for _, opts := range []ExecServerOptions{
		{Workspace: root, RunID: "run", Mode: ModeNone}, {Workspace: root},
		{Workspace: ".", RunID: "run"}, {Workspace: "/", RunID: "run"},
		{Workspace: engine.StateDir(), RunID: "run"},
	} {
		if _, err := engine.newExecServer(t.Context(), opts); err == nil {
			t.Fatalf("accepted %+v", opts)
		}
	}
	engine.setChain(noneOnlyChain()...)
	if _, err := engine.newExecServer(t.Context(), ExecServerOptions{Workspace: root, RunID: "run"}); err == nil {
		t.Fatal("accepted a non-enforcing backend")
	}
}

func requireExecServer(t *testing.T, engine *Runner) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("local Linux only")
	}
	report, err := engine.Doctor(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !report.Backends[0].Available {
		t.Skip(report.Backends[0].ProbeError)
	}
}

func TestExecServerIsolation(t *testing.T) {
	engine := newTestRunner(t)
	requireExecServer(t, engine)
	root := filepath.Join(t.TempDir(), "workspace")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	opts := ExecServerOptions{RunID: "run", Workspace: root, Mode: ModeStrict}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	open := func() *execServer {
		server, err := engine.newExecServer(ctx, opts)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			for _, hosted := range server.jobs {
				hosted.wait()
			}
			if err := server.task.Close(true); err != nil {
				t.Error(err)
			}
		})
		hello, code := server.dispatch(ctx, execRequest{Version: 1, Op: "hello", RunID: opts.RunID})
		if code != "" || hello.(map[string]any)["stdinPipe"] != false {
			t.Fatalf("hello: %v %s", hello, code)
		}
		return server
	}
	first, second := open(), open()
	start := execRequest{Version: 1, RunID: opts.RunID, Instance: first.instance, Op: "start", ID: "one", CallID: "call-1", Command: "printf forbidden > file"}
	response, code := first.dispatch(ctx, start)
	if code != "" {
		t.Fatal(code)
	}
	handle := response.(map[string]any)["handle"].(string)
	if _, code := second.dispatch(ctx, execRequest{Version: 1, RunID: opts.RunID, Instance: second.instance, Op: "status", Handle: handle}); code != "unknown_job" || first.instance == second.instance {
		t.Fatalf("cross-connection status: %s", code)
	}
	hosted := first.jobs[handle]
	hosted.wait()
	if result := hosted.job.Wait(); result.ExitCode == 0 || result.Mode != ModeStrict || result.LauncherFailed || result.Reason != TermExited {
		t.Fatalf("strict mode: %+v", result)
	}
	if _, err := os.Stat(filepath.Join(root, "file")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("strict write: %v", err)
	}
	start.ID, start.CallID, start.Stdin = "two", "call-2", true
	if _, code := first.dispatch(ctx, start); code != "stdin_unavailable" {
		t.Fatal(code)
	}
	if err := os.Rename(root, root+"-old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	start.ID, start.CallID, start.Stdin = "three", "call-3", false
	if _, code := first.dispatch(ctx, start); code != "workspace_changed" {
		t.Fatal(code)
	}
}

func TestExecServerRecordLimit(t *testing.T) {
	server := execServer{opts: ExecServerOptions{RunID: "run"}, instance: "instance", ready: true,
		records: make(map[string]execRecord), calls: make(map[string]string),
		jobs: map[string]*hostedJob{"live": {finished: make(chan struct{}), index: 1}},
	}
	request := execRequest{Version: 1, RunID: "run", Instance: "instance", Op: "write", Handle: "live", Index: 2, Text: "ignored"}
	for index := range execRecordLimit {
		request.ID = strconv.Itoa(index)
		request.CallID = "call-" + request.ID
		if _, code := server.dispatch(t.Context(), request); code != "stale_input" {
			t.Fatalf("request %d: %s", index, code)
		}
	}
	request.ID, request.CallID = "next", "call-next"
	if _, code := server.dispatch(t.Context(), request); code != "record_limit" {
		t.Fatalf("overflow: %s", code)
	}
	server.jobs["live"].index = 0
	request.ID, request.CallID = "0", "call-0"
	if _, code := server.dispatch(t.Context(), request); code != "stale_input" {
		t.Fatalf("first outcome lost: %s", code)
	}
	control := execRequest{Version: 1, ID: "status", RunID: "run", Instance: "instance", Op: "status", Handle: "live"}
	if status, code := server.dispatch(t.Context(), control); code != "" || status.(map[string]any)["done"] != false {
		t.Fatalf("management blocked: %v %s", status, code)
	}
	close(server.jobs["live"].finished)
	control.Op, control.ID = "release", "release"
	if _, code := server.dispatch(t.Context(), control); code != "" || len(server.jobs) != 0 {
		t.Fatalf("release blocked: %s", code)
	}
}

func TestExecServerBlockedResponse(t *testing.T) {
	engine := newTestRunner(t)
	requireExecServer(t, engine)
	opts := ExecServerOptions{RunID: "run", Workspace: t.TempDir()}
	input, requests := io.Pipe()
	defer requests.Close()
	responses, output := io.Pipe()
	defer responses.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- engine.ServeExec(ctx, opts, input, output) }()
	if _, err := io.WriteString(requests, "{}\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(responses, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("blocked response: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("blocked on response after cancellation")
	}
	assertNoHostedTasks(t, engine.StateDir())
}

func TestExecServerDisconnect(t *testing.T) {
	engine := newTestRunner(t)
	requireExecServer(t, engine)
	opts := ExecServerOptions{RunID: "run", Workspace: t.TempDir()}
	for _, data := range []string{strings.Repeat("a", execFrameLimit), `{"version":1,"op":"hello","id":"a","runId":"run"}`} {
		var output bytes.Buffer
		if err := engine.ServeExec(t.Context(), opts, io.NopCloser(strings.NewReader(data)), &output); err == nil || output.Len() != 0 {
			t.Fatalf("incomplete frame: err=%v %s", err, output.String())
		}
	}
	reader, writer := io.Pipe()
	defer writer.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- engine.ServeExec(ctx, opts, reader, io.Discard) }()
	if _, err := io.WriteString(writer, "{}\n"); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected cancellation, got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("blocked on input after cancellation")
	}
	assertNoHostedTasks(t, engine.StateDir())
}

func assertNoHostedTasks(t *testing.T, state string) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(state, "tasks"))
	if err != nil || len(entries) != 0 {
		t.Fatalf("unreclaimed tasks: %v, %v", entries, err)
	}
}

func TestExecServerProcess(t *testing.T) {
	engine := newTestRunner(t)
	requireExecServer(t, engine)
	root := t.TempDir()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, buildHelper(t), "exec-server", "--workspace", root, "--state-dir", engine.StateDir(), "--run-id", "run")
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			_ = input.Close()
			_ = cmd.Wait()
		}
	}()
	encoder, decoder := json.NewEncoder(input), json.NewDecoder(output)
	instance := ""
	call := func(request execRequest, wantError string) map[string]any {
		t.Helper()
		if request.Version == 0 {
			request.Version = execVersion
		}
		if request.RunID == "" {
			request.RunID = "run"
		}
		if request.Instance == "" && request.Op != "hello" {
			request.Instance = instance
		}
		if err := encoder.Encode(request); err != nil {
			t.Fatal(err)
		}
		var response execResponse
		if err := decoder.Decode(&response); err != nil {
			t.Fatalf("%s: %v", request.Op, err)
		}
		if response.ID != request.ID || response.Version != execVersion || response.Error != wantError {
			t.Fatalf("%s: %+v, want error %q", request.Op, response, wantError)
		}
		result, _ := response.Result.(map[string]any)
		return result
	}
	call(execRequest{ID: "v", Op: "hello", Version: 2}, "unsupported_version")
	call(execRequest{ID: "s", Op: "status"}, "wrong_instance")
	hello := call(execRequest{ID: "hello", Op: "hello"}, "")
	instance, _ = hello["instance"].(string)
	if instance == "" || hello["backend"] != "bwrap" || hello["network"] != NetworkNotIsolated || hello["stdinPipe"] != true || hello["workspace"] != root {
		t.Fatalf("capabilities: %v", hello)
	}
	start := execRequest{ID: "start", Op: "start", CallID: "tool-1", Command: "printf x >> starts; printf ready; cat; printf done >&2; exit 7", Stdin: true}
	first := call(start, "")
	handle, _ := first["handle"].(string)
	if handle == "" || call(start, "")["handle"] != handle {
		t.Fatal("replayed start changed handle")
	}
	conflict := start
	conflict.Command = "printf other"
	call(conflict, "request_conflict")
	conflict.ID = "another"
	call(conflict, "call_conflict")
	call(execRequest{ID: "outsider", Op: "cancel", Handle: handle, RunID: "other"}, "wrong_run")
	call(execRequest{ID: "old", Op: "read", Handle: handle, Instance: "old"}, "wrong_instance")
	call(execRequest{ID: "unknown", Op: "status", Handle: "missing"}, "unknown_job")
	call(execRequest{ID: "early", Op: "release", Handle: handle}, "job_active")
	call(execRequest{ID: "bad", Op: "start", CallID: "outside", Command: "true", WorkDir: engine.StateDir()}, "invalid_workdir")
	waitFor := func(request execRequest, field string, want any) map[string]any {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for {
			result := call(request, "")
			if result[field] == want {
				return result
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s wait for %s: %v", request.Op, field, result)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	page := waitFor(execRequest{ID: "read", Op: "read", Handle: handle, Stream: "stdout"}, "cursor", 5.0)
	if page["dataBase64"] != "cmVhZHk=" || page["done"] != false {
		t.Fatalf("live output: %v", page)
	}
	call(execRequest{ID: "stale", Op: "write", CallID: "stale", Handle: handle, Text: "ignored", Index: 2}, "stale_input")
	call(execRequest{ID: "over", Op: "write", CallID: "over", Handle: handle, Text: strings.Repeat("a", execInputLimit+1), Index: 1}, "invalid_input")
	write := execRequest{ID: "write", Op: "write", CallID: "tool-2", Handle: handle, Text: "hello", Index: 1, EOF: true}
	for range 2 {
		if got := call(write, ""); got["written"] != 5.0 || got["inputIndex"] != 0.0 {
			t.Fatalf("write: %v", got)
		}
	}
	write.Text = "other"
	call(write, "request_conflict")
	status := waitFor(execRequest{ID: "status", Op: "status", Handle: handle}, "done", true)
	exit, _ := status["exit"].(map[string]any)
	if exit["exitCode"] != 7.0 || exit["stdout"] != nil || exit["taskId"] != nil || exit["deniedPaths"] != nil || exit["backend"] != "bwrap" || exit["enforcement"] != "full" {
		t.Fatalf("exit: %v", exit)
	}
	if got := call(execRequest{ID: "out", Op: "read", Handle: handle, Stream: "stdout", Cursor: 5}, ""); got["dataBase64"] != "aGVsbG8=" {
		t.Fatalf("stdout: %v", got)
	}
	if got := call(execRequest{ID: "err", Op: "read", Handle: handle, Stream: "stderr"}, ""); got["dataBase64"] != "ZG9uZQ==" {
		t.Fatalf("stderr: %v", got)
	}
	call(execRequest{ID: "release", Op: "release", Handle: handle}, "")
	if call(start, "")["handle"] != handle {
		t.Fatal("released job restarted")
	}
	call(execRequest{ID: "released", Op: "status", Handle: handle}, "unknown_job")
	for _, action := range []string{"cancel", "timeout", "disconnect"} {
		launch := execRequest{ID: action, CallID: action, Op: "start", Command: "printf ready; sleep 30"}
		if action == "timeout" {
			launch.TimeoutMS = 150
		}
		handle = call(launch, "")["handle"].(string)
		if action != "timeout" {
			waitFor(execRequest{ID: "live", Op: "read", Handle: handle, Stream: "stdout"}, "cursor", 5.0)
		}
		if action == "disconnect" {
			break
		}
		want := "timeout"
		if action == "cancel" {
			call(execRequest{ID: "stop", Op: "cancel", Handle: handle}, "")
			want = "canceled"
		}
		result := waitFor(execRequest{ID: "done", Op: "status", Handle: handle}, "done", true)
		if result["exit"].(map[string]any)["reason"] != want {
			t.Fatalf("%s: %v", action, result)
		}
	}
	if err := input.Close(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	assertNoHostedTasks(t, engine.StateDir())
	if data, err := os.ReadFile(filepath.Join(root, "starts")); err != nil || string(data) != "x" {
		t.Fatalf("starts=%q %v", data, err)
	}
}
