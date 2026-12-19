package runner

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/startvibecoding/mothx-runner/internal/capability"
	"github.com/startvibecoding/mothx-runner/internal/policy"
	"github.com/startvibecoding/mothx-runner/internal/task"
)

const (
	execVersion      = 1
	execFrameLimit   = 64 << 10
	execPageLimit    = 16 << 10
	execInputLimit   = 2048
	execJobLimit     = 16
	execActiveLimit  = 8
	execRecordLimit  = 4096
	execTimeoutLimit = 600000
)

type ExecServerOptions struct {
	RunID         string
	Workspace     string
	Mode          Mode
	Readiness     *ExecReadiness `json:"-"`
	readinessOnly bool
	binding       *execBinding
	digest        string
	resident      *execResidentPolicy
	ssh           *sshProfile
}

type execRequest struct {
	Version      int    `json:"version"`
	ID           string `json:"id"`
	Op           string `json:"op"`
	RunID        string `json:"runId"`
	Instance     string `json:"instance,omitempty"`
	Binding      string `json:"binding,omitempty"`
	CallID       string `json:"callId,omitempty"`
	HostIdentity string `json:"hostIdentity,omitempty"`
	Service      string `json:"service,omitempty"`
	Handle       string `json:"handle,omitempty"`
	Command      string `json:"command,omitempty"`
	WorkDir      string `json:"workDir,omitempty"`
	TimeoutMS    int    `json:"timeoutMs,omitempty"`
	Stdin        bool   `json:"stdin,omitempty"`
	PTY          bool   `json:"pty,omitempty"`
	Stream       string `json:"stream,omitempty"`
	Cursor       int64  `json:"cursor,omitempty"`
	Index        int64  `json:"inputIndex,omitempty"`
	Text         string `json:"text,omitempty"`
	EOF          bool   `json:"eof,omitempty"`
}

type execResponse struct {
	Version int    `json:"version"`
	ID      string `json:"id"`
	Error   string `json:"error,omitempty"`
	Result  any    `json:"result,omitempty"`
}

type execRecord struct {
	digest   [sha256.Size]byte
	response execResponse
}

type execServer struct {
	opts           ExecServerOptions
	root           os.FileInfo
	task           *Task
	backend        string
	instance       string
	ready          bool
	queriesStopped bool
	jobs           map[string]*hostedJob
	records        map[string]execRecord
	calls          map[string]string
}

func (engine *Runner) ServeExec(ctx context.Context, opts ExecServerOptions, input io.ReadCloser, output io.Writer) (err error) {
	defer input.Close()
	server, err := engine.newExecServer(ctx, opts)
	if err != nil {
		return err
	}
	run, cancel := context.WithCancel(ctx)
	queries, cancelQueries := context.WithCancel(run)
	defer cancelQueries()
	defer func() {
		cancel()
		err = errors.Join(err, server.close())
	}()
	type frameResult struct {
		request execRequest
		valid   bool
		err     error
	}
	frames := make(chan frameResult)
	go func() {
		reader := bufio.NewReaderSize(input, execFrameLimit)
		for {
			frame, readErr := reader.ReadSlice('\n')
			if readErr != nil {
				cancelQueries()
			}
			if readErr == io.EOF && len(frame) != 0 {
				readErr = io.ErrUnexpectedEOF
			}
			request, valid := decodeExecRequest(frame)
			select {
			case frames <- frameResult{request, valid, readErr}:
			case <-run.Done():
				return
			}
			if readErr != nil {
				return
			}
		}
	}()
	for run.Err() == nil {
		var frame frameResult
		select {
		case <-run.Done():
			return run.Err()
		case frame = <-frames:
		}
		if frame.err == io.EOF {
			return nil
		}
		if frame.err != nil {
			return errors.New("invalid or incomplete exec-server frame")
		}
		if run.Err() != nil {
			return run.Err()
		}
		requestCtx := run
		if frame.request.Op == readinessOp {
			requestCtx = queries
		}
		response := server.respond(requestCtx, frame.request, frame.valid)
		if err := sendExecResponse(run, output, response); err != nil {
			return fmt.Errorf("exec-server response: %w", err)
		}
	}
	return run.Err()
}

func (server *execServer) close() error {
	for _, hosted := range server.jobs {
		hosted.wait()
	}
	return server.task.Close(true)
}

func (server *execServer) respond(ctx context.Context, request execRequest, valid bool) execResponse {
	response := execResponse{Version: execVersion, ID: request.ID, Error: "invalid_request"}
	if valid {
		response.Result, response.Error = server.dispatch(ctx, request)
	}
	return response
}

func sendExecResponse(ctx context.Context, output io.Writer, response execResponse) error {
	data, err := json.Marshal(response)
	if err != nil || len(data) >= execFrameLimit {
		return errors.New("invalid or oversized response")
	}
	return sendExecFrame(ctx, output, append(data, '\n'))
}

func sendExecFrame(ctx context.Context, output io.Writer, frame []byte) error {
	written := make(chan error, 1)
	go func() {
		count, err := output.Write(frame)
		if err == nil && count != len(frame) {
			err = io.ErrShortWrite
		}
		written <- err
	}()
	deadline, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	select {
	case err := <-written:
		return err
	case <-deadline.Done():
		if closer, ok := output.(io.Closer); ok {
			_ = closer.Close()
		}
		return deadline.Err()
	}
}

func (engine *Runner) newExecServer(ctx context.Context, opts ExecServerOptions) (*execServer, error) {
	if runtime.GOOS != "linux" || engine.opts.GOOS != runtime.GOOS {
		return nil, errors.New("exec-server requires local Linux")
	}
	if opts.Mode == "" {
		opts.Mode = ModeStandard
	}
	if opts.Mode != ModeStandard && opts.Mode != ModeStrict || task.ValidateID(opts.RunID) != nil {
		return nil, errors.New("exec-server requires a valid run ID and standard or strict mode")
	}
	root, err := policy.Canonical(opts.Workspace)
	if err != nil || !filepath.IsAbs(root) || root != opts.Workspace || root == filepath.Dir(root) {
		return nil, errors.New("workspace must be a canonical absolute directory other than root")
	}
	info, err := os.Stat(root)
	if err != nil || !info.IsDir() || opts.resident != nil && !os.SameFile(info, opts.resident.root) {
		return nil, errors.New("workspace must exist and be a directory")
	}
	state, err := policy.Canonical(engine.StateDir())
	if err != nil || policy.Overlaps(root, state) {
		return nil, errors.New("workspace and state directory must be disjoint")
	}
	selection, err := engine.chain.Select(ctx, capability.Need{WriteScope: true, DenyEntries: true}, FailRequire)
	if err != nil {
		return nil, fmt.Errorf("exec-server isolation unavailable: %w", err)
	}
	if !selection.Probed || !selection.Backend.Caps().ProcTree || selection.Enforcement != EnforcementFull {
		return nil, errors.New("exec-server requires a verified enforcing backend with process tree control")
	}
	if opts.ssh != nil && (selection.Backend.Name() != "bwrap" || !opts.ssh.valid(info)) {
		return nil, errors.New("SSH workspace or backend unavailable")
	}
	if opts.Readiness != nil {
		profile := *opts.Readiness
		if !profile.valid(opts, selection.Backend.Name()) {
			return nil, errors.New("invalid exec-server readiness profile")
		}
		opts.Readiness = &profile
	}
	instance, err := randomID("server")
	if err != nil {
		return nil, err
	}
	taskID, err := randomID("hosted")
	if err != nil {
		return nil, err
	}
	boundary := Policy{WorkspaceRoots: []string{root}, Mode: opts.Mode,
		Scope: ScopeCommand, FailMode: FailRequire, ProtectGit: true, EnvMode: "clean"}
	if binding := opts.binding; binding != nil {
		boundary.CredentialMask = binding.CredentialMask
		boundary.EnvMode = "allowlist"
		boundary.EnvAllow = binding.EnvAllow
	}
	if opts.ssh != nil {
		boundary.CredentialMask = opts.ssh.masks
	}
	handle, err := engine.Task(taskID, boundary)
	if err != nil {
		return nil, err
	}
	return &execServer{opts: opts, root: info, task: handle, instance: instance, backend: selection.Backend.Name(),
		jobs: make(map[string]*hostedJob), records: make(map[string]execRecord), calls: make(map[string]string)}, nil
}

func decodeExecRequest(frame []byte) (execRequest, bool) {
	var request execRequest
	if !utf8.Valid(frame) || json.Unmarshal(frame, &request) != nil || task.ValidateID(request.ID) != nil {
		return execRequest{}, false
	}
	allowed := " version id op runId instance binding "
	switch request.Op {
	case "hello":
		allowed = " version id op runId "
	case "start":
		allowed += "callId command workDir timeoutMs stdin pty "
	case readinessOp:
		allowed += "callId hostIdentity service "
	case "read":
		allowed += "handle stream cursor "
	case "write":
		allowed += "handle callId inputIndex text eof "
	case "status", "cancel", "release":
		allowed += "handle "
	default:
		return request, false
	}
	decoder := json.NewDecoder(bytes.NewReader(frame))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return request, false
	}
	fields := strings.Fields(allowed)
	seen := make(map[string]bool)
	for decoder.More() {
		key, err := decoder.Token()
		name, ok := key.(string)
		if err != nil || !ok || seen[name] || !slices.Contains(fields, name) {
			return request, false
		}
		seen[name] = true
		if value, err := decoder.Token(); err != nil || value == nil {
			return request, false
		}
	}
	return request, true
}

func (server *execServer) dispatch(ctx context.Context, request execRequest) (any, string) {
	if request.Version != execVersion {
		return nil, "unsupported_version"
	}
	if request.RunID != server.opts.RunID {
		return nil, "wrong_run"
	}
	if request.Op == "hello" {
		server.ready = true
		hello := map[string]any{
			"instance": server.instance, "runId": server.opts.RunID, "workspace": server.opts.Workspace,
			"target": "local", "platform": runtime.GOOS, "backend": server.backend, "mode": server.opts.Mode,
			"failMode": FailRequire, "network": NetworkNotIsolated, "scope": ScopeCommand, "protectGit": true,
			"stdinPipe": server.opts.Mode == ModeStandard, "pty": false, "separateStderr": true,
			"maxFrameBytes": execFrameLimit, "pageBytes": execPageLimit, "maxInputBytes": execInputLimit,
			"maxActive": execActiveLimit, "maxJobs": execJobLimit, "maxRecords": execRecordLimit, "maxTimeoutMs": execTimeoutLimit,
		}
		if server.opts.binding != nil {
			hello["binding"] = server.opts.digest
			hello["pty"] = server.terminalEnabled()
		}
		if server.opts.resident != nil {
			hello["resident"] = true
		}
		if profile := server.opts.Readiness; profile != nil && !server.queriesStopped {
			hello["services"] = profile.capabilities()
		}
		if profile := server.opts.ssh; profile != nil {
			hello["target"], hello["sshTarget"] = "ssh", profile.target
			hello["binding"], hello["stdinPipe"] = server.opts.digest, false
		}
		return hello, ""
	}
	if !server.ready || request.Instance != server.instance {
		return nil, "wrong_instance"
	}
	if request.Binding != server.opts.digest {
		return nil, "wrong_binding"
	}
	if server.opts.readinessOnly && request.Op != readinessOp {
		return nil, "invalid_request"
	}
	if request.Op != "start" && request.Op != "write" && request.Op != readinessOp {
		return server.control(request)
	}
	if task.ValidateID(request.CallID) != nil {
		return nil, "invalid_call"
	}
	data, err := json.Marshal(request)
	if err != nil {
		return nil, "invalid_request"
	}
	digest := sha256.Sum256(data)
	if record, ok := server.records[request.ID]; ok {
		if record.digest != digest {
			return nil, "request_conflict"
		}
		return record.response.Result, record.response.Error
	}
	if _, exists := server.calls[request.CallID]; exists {
		return nil, "call_conflict"
	}
	if len(server.records) >= execRecordLimit {
		return nil, "record_limit"
	}
	var response execResponse
	switch request.Op {
	case "start":
		response.Result, response.Error = server.start(ctx, request)
	case "write":
		response.Result, response.Error = server.write(ctx, request)
	case readinessOp:
		response.Result, response.Error = server.checkReadiness(ctx, request)
		if server.opts.readinessOnly {
			server.queriesStopped = true
		}
	}
	server.records[request.ID] = execRecord{digest, response}
	server.calls[request.CallID] = request.ID
	return response.Result, response.Error
}
