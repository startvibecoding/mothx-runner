package runner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/startvibecoding/mothx-runner/internal/policy"
)

var sshName = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}@[a-z0-9][a-z0-9.-]{0,252}$`)
var sshDigest = regexp.MustCompile(`^[a-f0-9]{64}$`)

type sshBinding struct {
	Version   int    `json:"version"`
	RunID     string `json:"runId"`
	Workspace string `json:"workspace"`
	Owner     string `json:"owner"`
	Target    string `json:"sshTarget"`
}

type sshProfile struct {
	target, workspace string
	root, git         os.FileInfo
	masks             []string
}

func (profile *sshProfile) valid(info os.FileInfo) bool {
	if !os.SameFile(info, profile.root) {
		return false
	}
	git, err := os.Lstat(filepath.Join(profile.workspace, ".git"))
	if profile.git == nil {
		return os.IsNotExist(err)
	}
	return err == nil && git.IsDir() && os.SameFile(git, profile.git)
}

func newSSHProfile(target, workspace string) (*sshProfile, error) {
	invalid := errors.New("invalid SSH target or workspace")
	canonical, err := policy.Canonical(workspace)
	if runtime.GOOS != "linux" || !sshName.MatchString(target) || strings.HasPrefix(target, "root@") || err != nil || canonical != workspace || !filepath.IsAbs(workspace) || policy.Contains(workspace, "/tmp") {
		return nil, invalid
	}
	root, err := os.Stat(workspace)
	if err != nil || !root.IsDir() {
		return nil, invalid
	}
	account, err := user.Current()
	username, _, _ := strings.Cut(target, "@")
	if err != nil || account.Uid == "0" || account.Username != username || !filepath.IsAbs(account.HomeDir) || policy.Contains(workspace, account.HomeDir) {
		return nil, invalid
	}
	profile := &sshProfile{target: target, workspace: workspace, root: root, masks: []string{"/etc/shadow", "/etc/gshadow", "/etc/passwd", "/root"}}
	for _, name := range []string{".ssh", ".mothx", ".aws", ".gnupg", ".netrc", ".npmrc"} {
		path := filepath.Join(account.HomeDir, name)
		if policy.Overlaps(path, workspace) {
			return nil, invalid
		}
		profile.masks = append(profile.masks, path)
	}
	profile.git, err = os.Lstat(filepath.Join(workspace, ".git"))
	if err != nil && !os.IsNotExist(err) || !profile.valid(root) {
		return nil, invalid
	}
	return profile, nil
}

func ServeSSHExec(ctx context.Context, target, workspace string, input io.ReadCloser, output io.Writer) error {
	profile, err := newSSHProfile(target, workspace)
	if err != nil {
		_ = input.Close()
		return err
	}
	return serveBoundExec(ctx, "", ExecServerOptions{ssh: profile}, input, output)
}

func (profile *sshProfile) serve(ctx context.Context, data []byte, input io.ReadCloser, output io.Writer) error {
	defer input.Close()
	engine, opts, cleanup, err := profile.bind(data)
	if err != nil {
		return err
	}
	defer cleanup()
	return engine.ServeExec(ctx, opts, input, output)
}

func (profile *sshProfile) bind(data []byte) (*Runner, ExecServerOptions, func(), error) {
	var binding sshBinding
	invalid := errors.New("invalid SSH exec-server binding")
	if json.Unmarshal(data, &binding) != nil || binding.Version != execVersion || binding.Target != profile.target || binding.Workspace != profile.workspace || !sshDigest.MatchString(binding.Owner) || !sshDigest.MatchString(binding.RunID) {
		return nil, ExecServerOptions{}, nil, invalid
	}
	canonical, err := json.Marshal(binding)
	if err != nil || !bytes.Equal(data, canonical) {
		return nil, ExecServerOptions{}, nil, invalid
	}
	state, err := os.MkdirTemp("/tmp", "mothx-ssh-*")
	if err != nil {
		return nil, ExecServerOptions{}, nil, err
	}
	cleanup := func() { _ = os.RemoveAll(state) }
	engine, err := New(Options{StateDir: state, ParentEnv: []string{"PATH=/usr/bin:/bin", "LANG=C", "HOME=/tmp"}})
	if err != nil {
		cleanup()
		return nil, ExecServerOptions{}, nil, err
	}
	opts := ExecServerOptions{RunID: binding.RunID, Workspace: profile.workspace, Mode: ModeStandard, ssh: profile, digest: fmt.Sprintf("%x", sha256.Sum256(data))}
	return engine, opts, cleanup, nil
}
