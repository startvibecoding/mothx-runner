package runner

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"
)

func TestExecServerBinding(t *testing.T) {
	opts := ExecServerOptions{RunID: "run", Workspace: "/project", Mode: ModeStandard}
	binding := execBinding{Version: 1, RunID: opts.RunID, Workspace: opts.Workspace, Shell: "/bin/sh", Owner: strings.Repeat("a", 64), CredentialMask: []string{"/project/private"}, EnvAllow: []string{"HOME"}, ParentEnv: []string{"HOME=/home/test"}, Env: map[string]string{"TEST": "literal"}}
	encode := func(value execBinding) []byte {
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	data := encode(binding)
	if _, err := parseExecBinding(data, opts); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*execBinding){
		func(value *execBinding) { value.Owner = strings.Repeat("x", 64) },
		func(value *execBinding) { value.Version = 0 }, func(value *execBinding) { value.Workspace = "/other" },
		func(value *execBinding) { value.RunID = "other" }, func(value *execBinding) { value.Shell = "/project/sh" },
		func(value *execBinding) { value.CredentialMask = nil }, func(value *execBinding) { value.CredentialMask = []string{"relative"} },
		func(value *execBinding) { value.ParentEnv = []string{"NOT_ALLOWED=value"} }, func(value *execBinding) { value.Env = map[string]string{"a=b": "x"} },
	} {
		changed := binding
		mutate(&changed)
		if _, err := parseExecBinding(encode(changed), opts); err == nil {
			t.Fatal("accepted invalid binding")
		}
	}
	for _, prefix := range []string{`{"mode":"none",`, `{"version":1,`, `{"extraWritable":["/"],`} {
		if _, err := parseExecBinding(append([]byte(prefix), data[1:]...), opts); err == nil {
			t.Fatal("accepted extra binding field")
		}
	}
	for _, mode := range []Mode{ModeStrict, ModeNone} {
		opts.Mode = mode
		if _, err := parseExecBinding(data, opts); err == nil {
			t.Fatal("unsupported mode accepted")
		}
	}
}

func TestExecServerBoundHandshake(t *testing.T) {
	engine := newTestRunner(t)
	requireExecServer(t, engine)
	opts := ExecServerOptions{RunID: "run", Workspace: t.TempDir(), Mode: ModeStandard}
	binding := execBinding{Version: 1, RunID: opts.RunID, Workspace: opts.Workspace, Shell: "/bin/bash", Owner: strings.Repeat("b", 64), CredentialMask: []string{t.TempDir()}, ParentEnv: []string{}, Env: map[string]string{"PROBE": "not-echoed"}}
	data, err := json.Marshal(binding)
	if err != nil {
		t.Fatal(err)
	}
	const hello = `{"version":1,"id":"hello","op":"hello","runId":"run"}` + "\n"
	var output bytes.Buffer
	serve := func(input string) error {
		return ServeBoundExec(t.Context(), engine.StateDir(), opts, io.NopCloser(strings.NewReader(input)), &output)
	}
	if err := serve(hello); err == nil || output.Len() != 0 {
		t.Fatal("plain protocol accepted")
	}
	if err := serve(string(data) + "\n" + hello); err != nil {
		t.Fatal(err)
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(data))
	if !strings.Contains(output.String(), digest) || strings.Contains(output.String(), "not-echoed") {
		t.Fatal("wrong binding response")
	}
	opts.digest = digest
	server := execServer{opts: opts, instance: "server", ready: true}
	request := execRequest{Version: 1, Op: "status", Instance: "server", RunID: "run"}
	if _, code := server.dispatch(t.Context(), request); code != "wrong_binding" {
		t.Fatal(code)
	}
	request.Binding = digest
	if _, code := server.dispatch(t.Context(), request); code != "unknown_job" {
		t.Fatal(code)
	}
	assertNoHostedTasks(t, engine.StateDir())
}
