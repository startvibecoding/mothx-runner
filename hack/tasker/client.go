package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type clientConfig struct {
	Server   string
	Token    string
	Insecure bool
	Timeout  time.Duration
}

func addClientFlags(fs *flag.FlagSet) (server, token *string, insecure *bool, timeout *time.Duration) {
	server = fs.String("server", envDefault("MOTHX_TASKER_SERVER", "http://127.0.0.1:8765"), "tasker base URL")
	token = fs.String("token", os.Getenv("MOTHX_TASKER_TOKEN"), "bearer token (default $MOTHX_TASKER_TOKEN)")
	insecure = fs.Bool("insecure", false, "skip TLS certificate verification")
	timeout = fs.Duration("http-timeout", 30*time.Minute, "HTTP deadline for the whole request")
	return server, token, insecure, timeout
}

func buildClientConfig(server, token string, insecure bool, timeout time.Duration) (clientConfig, error) {
	if strings.TrimSpace(token) == "" {
		return clientConfig{}, errors.New("token required: pass --token or set MOTHX_TASKER_TOKEN")
	}
	if strings.TrimSpace(server) == "" {
		return clientConfig{}, errors.New("server URL required")
	}
	return clientConfig{Server: server, Token: token, Insecure: insecure, Timeout: timeout}, nil
}

func cmdRunClient(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	server, token, insecure, httpTimeout := addClientFlags(fs)
	asJSON := fs.Bool("json", false, "print the raw result JSON instead of rendered output")
	taskTimeout := fs.Int("task-timeout", 0, "server-side task timeout in seconds (0 = server default)")
	positional, taskArgs, err := parseClientArgs(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}

	serverCfg, err := buildClientConfig(*server, *token, *insecure, *httpTimeout)
	if err != nil {
		fmt.Fprintf(stderr, "mothx-tasker: %v\n", err)
		return exitTasker
	}

	if len(positional) == 0 {
		fmt.Fprintln(stderr, "mothx-tasker: run needs a task name (see \"mothx-tasker help\")")
		return exitUsage
	}
	task := positional[0]
	argv := append(append([]string(nil), positional[1:]...), taskArgs...)

	payload, err := json.Marshal(RunRequest{Task: task, Args: argv, TimeoutSeconds: *taskTimeout})
	if err != nil {
		fmt.Fprintf(stderr, "mothx-tasker: encode request: %v\n", err)
		return exitTasker
	}

	var res RunResult
	if err := apiCall(serverCfg, http.MethodPost, "/v1/run", bytes.NewReader(payload), int64(len(payload)), map[string]string{
		"Content-Type": "application/json",
	}, &res); err != nil {
		fmt.Fprintf(stderr, "mothx-tasker: %v\n", err)
		return exitTasker
	}

	if *asJSON {
		if err := writePretty(stdout, res); err != nil {
			fmt.Fprintf(stderr, "mothx-tasker: %v\n", err)
			return exitTasker
		}
	} else {
		printRunResult(stdout, stderr, &res)
	}
	return resultExit(&res)
}

func cmdPush(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("push", flag.ContinueOnError)
	fs.SetOutput(stderr)
	server, token, insecure, httpTimeout := addClientFlags(fs)
	file := fs.String("file", "", "local file to upload")
	name := fs.String("name", "", "remote file name (default: base name of --file)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if len(fs.Args()) != 0 {
		fmt.Fprintf(stderr, "mothx-tasker: unexpected arguments: %v\n", fs.Args())
		return exitUsage
	}
	if *file == "" {
		fmt.Fprintln(stderr, "mothx-tasker: push needs --file")
		return exitUsage
	}

	cfg, err := buildClientConfig(*server, *token, *insecure, *httpTimeout)
	if err != nil {
		fmt.Fprintf(stderr, "mothx-tasker: %v\n", err)
		return exitTasker
	}

	remoteName := *name
	if remoteName == "" {
		remoteName = filepath.Base(*file)
	}
	if err := validateFileName(remoteName); err != nil {
		fmt.Fprintf(stderr, "mothx-tasker: %v\n", err)
		return exitUsage
	}

	f, err := os.Open(*file)
	if err != nil {
		fmt.Fprintf(stderr, "mothx-tasker: %v\n", err)
		return exitTasker
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		fmt.Fprintf(stderr, "mothx-tasker: %v\n", err)
		return exitTasker
	}
	if info.IsDir() {
		fmt.Fprintf(stderr, "mothx-tasker: %s is a directory\n", *file)
		return exitUsage
	}

	var res uploadResponse
	if err := apiCall(cfg, http.MethodPut, "/v1/file", f, info.Size(), map[string]string{
		"Content-Type":     "application/octet-stream",
		"X-Mothx-Filename": remoteName,
	}, &res); err != nil {
		fmt.Fprintf(stderr, "mothx-tasker: %v\n", err)
		return exitTasker
	}

	fmt.Fprintf(stdout, "uploaded %s (%d bytes, sha256=%s)\n", res.Name, res.Size, res.SHA256)
	return exitOK
}

func cmdHealth(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("health", flag.ContinueOnError)
	fs.SetOutput(stderr)
	server, token, insecure, httpTimeout := addClientFlags(fs)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	cfg, err := buildClientConfig(*server, *token, *insecure, *httpTimeout)
	if err != nil {
		fmt.Fprintf(stderr, "mothx-tasker: %v\n", err)
		return exitTasker
	}
	var raw json.RawMessage
	if err := apiCall(cfg, http.MethodGet, "/healthz", nil, -1, nil, &raw); err != nil {
		fmt.Fprintf(stderr, "mothx-tasker: %v\n", err)
		return exitTasker
	}
	printIndented(stdout, raw)
	return exitOK
}

func cmdTasks(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("tasks", flag.ContinueOnError)
	fs.SetOutput(stderr)
	server, token, insecure, httpTimeout := addClientFlags(fs)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	cfg, err := buildClientConfig(*server, *token, *insecure, *httpTimeout)
	if err != nil {
		fmt.Fprintf(stderr, "mothx-tasker: %v\n", err)
		return exitTasker
	}
	var raw json.RawMessage
	if err := apiCall(cfg, http.MethodGet, "/v1/tasks", nil, -1, nil, &raw); err != nil {
		fmt.Fprintf(stderr, "mothx-tasker: %v\n", err)
		return exitTasker
	}
	printIndented(stdout, raw)
	return exitOK
}

func apiCall(cfg clientConfig, method, path string, body io.Reader, contentLength int64, headers map[string]string, out any) error {
	url := strings.TrimRight(cfg.Server, "/") + path
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+cfg.Token)
	if contentLength >= 0 {
		req.ContentLength = contentLength
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	if cfg.Insecure {
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // #nosec G402 -- explicit --insecure opt-in
	}
	client := &http.Client{Timeout: cfg.Timeout, Transport: transport}

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(raw, &e)
		msg := strings.TrimSpace(string(raw))
		if e.Error != "" {
			msg = e.Error
		}
		return fmt.Errorf("server returned %s: %s", resp.Status, msg)
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
	}
	return nil
}

func resultExit(res *RunResult) int {
	switch {
	case res.Error != "":
		return exitTasker
	case res.ExitCode != 0:
		return exitTasked
	default:
		return exitOK
	}
}

func printRunResult(stdout, stderr io.Writer, res *RunResult) {
	for _, step := range res.Steps {
		fmt.Fprintf(stdout, "===== %s (exit %d, %dms) =====\n", step.Task, step.ExitCode, step.DurationMS)
		writeOutput(stdout, stderr, step.Stdout, step.Stderr)
		if step.Error != "" {
			fmt.Fprintf(stderr, "[mothx-tasker] %s error: %s\n", step.Task, step.Error)
		}
	}
	if len(res.Steps) == 0 {
		writeOutput(stdout, stderr, res.Stdout, res.Stderr)
	} else if res.Stdout != "" {
		fmt.Fprint(stdout, res.Stdout)
		if !strings.HasSuffix(res.Stdout, "\n") {
			fmt.Fprintln(stdout)
		}
	}
	if res.Error != "" {
		fmt.Fprintf(stderr, "[mothx-tasker] error: %s\n", res.Error)
	}

	status := fmt.Sprintf("[mothx-tasker] task=%s exit=%d duration=%dms", res.Task, res.ExitCode, res.DurationMS)
	if res.Truncated {
		status += " truncated=true"
	}
	fmt.Fprintln(stderr, status)
}

func writeOutput(stdout, stderr io.Writer, out, errOut string) {
	if out != "" {
		fmt.Fprint(stdout, out)
		if !strings.HasSuffix(out, "\n") {
			fmt.Fprintln(stdout)
		}
	}
	if errOut != "" {
		fmt.Fprint(stderr, errOut)
		if !strings.HasSuffix(errOut, "\n") {
			fmt.Fprintln(stderr)
		}
	}
}

func writePretty(w io.Writer, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(w, string(raw))
	return err
}

func printIndented(w io.Writer, raw json.RawMessage) {
	var buf bytes.Buffer
	if err := json.Indent(&buf, raw, "", "  "); err != nil {
		fmt.Fprintln(w, string(raw))
		return
	}
	fmt.Fprintln(w, buf.String())
}

func envDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// parseClientArgs parses tasker flags anywhere before an optional "--"
// separator. Everything after "--" is passed to the remote task untouched, so
// task arguments that look like flags must use the separator:
//
//	mothx-tasker run doctor --json
//	mothx-tasker run gotest -- -race ./...
func parseClientArgs(fs *flag.FlagSet, args []string) (positional, taskArgs []string, err error) {
	before := args
	for i, a := range args {
		if a == "--" {
			before = args[:i]
			taskArgs = append([]string(nil), args[i+1:]...)
			break
		}
	}

	var flags []string
	for i := 0; i < len(before); i++ {
		a := before[i]
		if a == "-" || !strings.HasPrefix(a, "-") {
			positional = append(positional, a)
			continue
		}
		flags = append(flags, a)

		name := strings.TrimLeft(a, "-")
		if eq := strings.IndexByte(name, '='); eq >= 0 {
			name = name[:eq]
		}
		f := fs.Lookup(name)
		if f == nil || isBoolFlag(f) || strings.ContainsRune(a, '=') {
			continue
		}
		if i+1 < len(before) {
			flags = append(flags, before[i+1])
			i++
		}
	}

	if err := fs.Parse(append(flags, positional...)); err != nil {
		return nil, nil, err
	}
	positional = fs.Args()
	if taskArgs == nil {
		taskArgs = []string{}
	}
	return positional, taskArgs, nil
}

func isBoolFlag(f *flag.Flag) bool {
	bf, ok := f.Value.(interface{ IsBoolFlag() bool })
	return ok && bf.IsBoolFlag()
}
