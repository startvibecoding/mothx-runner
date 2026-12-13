package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testServer(t *testing.T, mutate func(*serverConfig)) (*server, *httptest.Server) {
	t.Helper()
	cfg := serverConfig{
		Token:          "test-token",
		Workdir:        t.TempDir(),
		AllowExec:      true,
		MaxOutputBytes: 1 << 20,
		MaxUploadBytes: 1 << 20,
		MaxConcurrent:  2,
		DefaultTimeout: 30 * time.Second,
		MaxTimeout:     time.Minute,
	}
	if mutate != nil {
		mutate(&cfg)
	}
	srv, err := newServer(cfg)
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	hs := httptest.NewServer(srv.handler())
	t.Cleanup(hs.Close)
	return srv, hs
}

func postRun(t *testing.T, hs *httptest.Server, token string, req RunRequest) (*http.Response, RunResult) {
	t.Helper()
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	httpReq, err := http.NewRequest(http.MethodPost, hs.URL+"/v1/run", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	httpReq.Header.Set("Authorization", "Bearer "+token)
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(httpReq)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	var res RunResult
	if resp.StatusCode == http.StatusOK {
		if err := json.Unmarshal(raw, &res); err != nil {
			t.Fatalf("decode result: %v (%s)", err, raw)
		}
	}
	return resp, res
}

func TestAuthRequired(t *testing.T) {
	_, hs := testServer(t, nil)

	resp, err := http.Get(hs.URL + "/healthz")
	if err != nil {
		t.Fatalf("healthz: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("without token: got %d, want 401", resp.StatusCode)
	}

	req, err := http.NewRequest(http.MethodGet, hs.URL+"/healthz", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer test-token")
	resp2, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("healthz with token: %v", err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("with token: got %d, want 200", resp2.StatusCode)
	}
}

func TestUnknownTask(t *testing.T) {
	_, hs := testServer(t, nil)
	resp, _ := postRun(t, hs, "test-token", RunRequest{Task: "nope"})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("got %d, want 404", resp.StatusCode)
	}
}

func TestExecDisabled(t *testing.T) {
	_, hs := testServer(t, func(cfg *serverConfig) { cfg.AllowExec = false })
	resp, _ := postRun(t, hs, "test-token", RunRequest{Task: "exec", Args: []string{"go", "version"}})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("got %d, want 403", resp.StatusCode)
	}
}

func TestExecRunsArgvWithoutShell(t *testing.T) {
	_, hs := testServer(t, nil)
	resp, res := postRun(t, hs, "test-token", RunRequest{Task: "exec", Args: []string{"go", "version"}})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("got %d, want 200", resp.StatusCode)
	}
	if res.ExitCode != 0 {
		t.Fatalf("exit code = %d, stderr = %q", res.ExitCode, res.Stderr)
	}
	if !strings.Contains(res.Stdout, "go version") {
		t.Fatalf("stdout = %q, want it to contain %q", res.Stdout, "go version")
	}
}

func TestExecCwdEscapeRejected(t *testing.T) {
	_, hs := testServer(t, nil)
	resp, _ := postRun(t, hs, "test-token", RunRequest{
		Task: "exec",
		Args: []string{"go", "version"},
		Cwd:  "../outside",
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("got %d, want 400", resp.StatusCode)
	}
}

func TestOutputCap(t *testing.T) {
	_, hs := testServer(t, func(cfg *serverConfig) { cfg.MaxOutputBytes = 8 })
	resp, res := postRun(t, hs, "test-token", RunRequest{Task: "exec", Args: []string{"go", "version"}})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("got %d, want 200", resp.StatusCode)
	}
	if !res.Truncated {
		t.Fatalf("expected truncated output, got %q", res.Stdout)
	}
	if len(res.Stdout) > 8 {
		t.Fatalf("stdout kept %d bytes, cap is 8", len(res.Stdout))
	}
}

func TestUploadRejectsUnsafeNames(t *testing.T) {
	_, hs := testServer(t, nil)
	names := []string{
		"",
		".",
		"..",
		"../evil.exe",
		"a/b",
		`a\b`,
		"C:evil.exe",
		"CON",
		"nul.txt",
		"COM1",
		"a:b",
		"bad?.exe",
		"trailing.",
	}
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodPut, hs.URL+"/v1/file", strings.NewReader("x"))
			if err != nil {
				t.Fatalf("new request: %v", err)
			}
			req.Header.Set("Authorization", "Bearer test-token")
			req.Header.Set("X-Mothx-Filename", name)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("do: %v", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("%q: got %d, want 400", name, resp.StatusCode)
			}
		})
	}
}

func TestUploadInstallsFile(t *testing.T) {
	srv, hs := testServer(t, nil)
	req, err := http.NewRequest(http.MethodPut, hs.URL+"/v1/file", strings.NewReader("hello runner"))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer test-token")
	req.Header.Set("X-Mothx-Filename", "mothx-runner.exe")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("got %d, want 200: %s", resp.StatusCode, body)
	}
	var out uploadResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.Name != "mothx-runner.exe" || out.Size != int64(len("hello runner")) {
		t.Fatalf("unexpected response: %+v", out)
	}
	got, err := os.ReadFile(filepath.Join(srv.cfg.Workdir, "bin", "mothx-runner.exe"))
	if err != nil {
		t.Fatalf("read installed file: %v", err)
	}
	if string(got) != "hello runner" {
		t.Fatalf("installed content = %q", got)
	}
}

func TestValidateFileName(t *testing.T) {
	valid := []string{"mothx-runner.exe", "mothx-tasker.exe", "doctor.json", "a..b", "COM10"}
	for _, name := range valid {
		if err := validateFileName(name); err != nil {
			t.Errorf("validateFileName(%q) = %v, want nil", name, err)
		}
	}
	invalid := []string{"", ".", "..", "a/b", `a\b`, "C:x", "CON", "nul.txt", "COM1", "LPT9", "a?.b", "trailing."}
	for _, name := range invalid {
		if err := validateFileName(name); err == nil {
			t.Errorf("validateFileName(%q) = nil, want error", name)
		}
	}
}

func TestWithin(t *testing.T) {
	base := t.TempDir()
	inside := filepath.Join(base, "sub", "file")
	if !within(base, inside) {
		t.Fatalf("within(%q, %q) = false, want true", base, inside)
	}
	if within(base, filepath.Dir(base)) {
		t.Fatalf("within(%q, %q) = true, want false", base, filepath.Dir(base))
	}
}

func TestGoTaskSubcommands(t *testing.T) {
	srv, _ := testServer(t, func(cfg *serverConfig) { cfg.Source = t.TempDir() })
	cases := map[string]string{"gotest": "test", "build": "build", "vet": "vet"}
	for task, want := range cases {
		plan, aerr := srv.plan(RunRequest{Task: task})
		if aerr != nil {
			t.Fatalf("%s: %v", task, aerr)
		}
		if len(plan.argv) < 2 || plan.argv[0] != "go" || plan.argv[1] != want {
			t.Fatalf("%s: argv = %v, want go %s ...", task, plan.argv, want)
		}
		if plan.cwd != srv.cfg.Source {
			t.Fatalf("%s: cwd = %q, want %q", task, plan.cwd, srv.cfg.Source)
		}
	}
}

func TestIsLoopbackHost(t *testing.T) {
	cases := map[string]bool{
		"127.0.0.1:8765": true,
		"localhost:8765": true,
		"[::1]:8765":     true,
		"0.0.0.0:8765":   false,
		"[::]:8765":      false,
		":8765":          false,
	}
	for addr, want := range cases {
		if got := isLoopbackHost(addr); got != want {
			t.Errorf("isLoopbackHost(%q) = %v, want %v", addr, got, want)
		}
	}
}
