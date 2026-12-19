package runner

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

type execBinding struct {
	Version        int               `json:"version"`
	RunID          string            `json:"runId"`
	Workspace      string            `json:"workspace"`
	Owner          string            `json:"owner"`
	Shell          string            `json:"shell"`
	CredentialMask []string          `json:"credentialMask"`
	EnvAllow       []string          `json:"envAllow"`
	ParentEnv      []string          `json:"parentEnv"`
	Env            map[string]string `json:"env"`
	PTY            bool              `json:"pty,omitempty"`
}

func parseExecBinding(data []byte, opts ExecServerOptions) (*execBinding, error) {
	invalid := errors.New("invalid exec-server binding")
	var binding execBinding
	if len(data) >= execFrameLimit || json.Unmarshal(data, &binding) != nil {
		return nil, invalid
	}
	canonical, err := json.Marshal(binding)
	if err != nil || !bytes.Equal(data, canonical) || binding.Version != execVersion || binding.RunID != opts.RunID || binding.Workspace != opts.Workspace || opts.Mode != ModeStandard || len(binding.Owner) != 64 || len(binding.CredentialMask) == 0 || binding.ParentEnv == nil {
		return nil, invalid
	}
	if _, err := hex.DecodeString(binding.Owner); err != nil {
		return nil, invalid
	}
	switch binding.Shell {
	case "/bin/bash", "/bin/sh", "/bin/zsh", "/usr/bin/bash", "/usr/bin/sh", "/usr/bin/zsh":
	default:
		return nil, invalid
	}
	for _, path := range binding.CredentialMask {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsRune(path, 0) {
			return nil, invalid
		}
	}
	for _, key := range binding.EnvAllow {
		if key == "" || strings.ContainsAny(key, "=\x00\n\r") {
			return nil, invalid
		}
	}
	for _, entry := range binding.ParentEnv {
		key, _, ok := strings.Cut(entry, "=")
		if !ok || !slices.Contains(binding.EnvAllow, key) || strings.ContainsRune(entry, 0) {
			return nil, invalid
		}
	}
	for key, value := range binding.Env {
		if key == "" || strings.ContainsAny(key, "=\x00\n\r") || strings.ContainsRune(value, 0) {
			return nil, invalid
		}
	}
	return &binding, nil
}

type execResidentPolicy struct {
	root         os.FileInfo
	mu           sync.Mutex
	masks, allow []string
	pty          bool
}

func (policy *execResidentPolicy) accept(binding *execBinding) bool {
	policy.mu.Lock()
	defer policy.mu.Unlock()
	if policy.masks == nil {
		policy.masks = slices.Clone(binding.CredentialMask)
		policy.allow = slices.Clone(binding.EnvAllow)
		policy.pty = binding.PTY
	}
	return policy.pty == binding.PTY && slices.Equal(policy.masks, binding.CredentialMask) && slices.Equal(policy.allow, binding.EnvAllow)
}

type execInput struct {
	*bufio.Reader
	io.Closer
}

func ServeBoundExec(ctx context.Context, stateDir string, opts ExecServerOptions, input io.ReadCloser, output io.Writer) error {
	return serveBoundExec(ctx, stateDir, opts, input, output)
}

func serveBoundExec(ctx context.Context, stateDir string, opts ExecServerOptions, input io.ReadCloser, output io.Writer) error {
	reader := bufio.NewReaderSize(input, execFrameLimit)
	type firstFrame struct {
		data []byte
		err  error
	}
	first := make(chan firstFrame, 1)
	go func() {
		data, err := reader.ReadSlice('\n')
		first <- firstFrame{data, err}
	}()
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	var frame firstFrame
	select {
	case frame = <-first:
	case <-ctx.Done():
		_ = input.Close()
		return ctx.Err()
	case <-timer.C:
		_ = input.Close()
		return errors.New("exec-server binding timeout")
	}
	if frame.err != nil {
		_ = input.Close()
		return errors.New("incomplete exec-server binding")
	}
	data := frame.data[:len(frame.data)-1]
	if opts.ssh != nil {
		return opts.ssh.serve(ctx, data, execInput{reader, input}, output)
	}
	binding, err := parseExecBinding(data, opts)
	if err != nil {
		_ = input.Close()
		return err
	}
	if opts.readinessOnly && (opts.Readiness == nil || binding.PTY || len(binding.ParentEnv)+len(binding.Env)+len(binding.EnvAllow) != 0) {
		_ = input.Close()
		return errors.New("invalid managed readiness binding")
	}
	if opts.resident != nil && !opts.resident.accept(binding) {
		_ = input.Close()
		return errors.New("resident exec-server policy changed")
	}
	engine, err := New(Options{StateDir: stateDir, ParentEnv: binding.ParentEnv})
	if err != nil {
		_ = input.Close()
		return err
	}
	opts.binding = binding
	opts.digest = fmt.Sprintf("%x", sha256.Sum256(data))
	return engine.ServeExec(ctx, opts, execInput{reader, input}, output)
}
