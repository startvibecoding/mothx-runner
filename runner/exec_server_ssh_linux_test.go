package runner

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
)

func sshTestTarget(test *testing.T) string {
	test.Helper()
	account, err := user.Current()
	if err != nil || account.Uid == "0" || !sshName.MatchString(account.Username+"@lab.invalid") {
		test.Skip("SSH subsystem requires a non-root Linux account")
	}
	return account.Username + "@lab.invalid"
}

func TestExecServerSSHBinding(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	root := t.TempDir()
	target := sshTestTarget(t)
	for _, name := range []string{"root@lab", "-option", "build@lab extra", "wrong_" + target} {
		if _, err := newSSHProfile(name, root); err == nil {
			t.Fatalf("accepted %q", name)
		}
	}
	binding := sshBinding{1, strings.Repeat("a", 64), root, strings.Repeat("b", 64), target}
	data, err := json.Marshal(binding)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		strings.Replace(string(data), target, "build@other", 1), strings.Replace(string(data), root, "/elsewhere", 1),
		`{"env":{"TEST":"ignored"},` + string(data[1:]), `{"mode":"none",` + string(data[1:]),
		`{"version":1,` + string(data[1:]), strings.Replace(string(data), binding.Owner, "bad", 1),
	} {
		var output bytes.Buffer
		if err := ServeSSHExec(t.Context(), target, root, io.NopCloser(strings.NewReader(bad+"\n")), &output); err == nil || output.Len() != 0 {
			t.Fatalf("accepted invalid SSH profile: %v", err)
		}
	}
	profile, err := newSSHProfile(target, root)
	if err != nil {
		t.Fatal(err)
	}
	git := filepath.Join(root, ".git")
	if err := os.WriteFile(git, []byte("gitdir: /elsewhere"), 0600); err != nil {
		t.Fatal(err)
	}
	if profile.valid(profile.root) {
		t.Fatal("ignored new git identity")
	}
	if _, err := newSSHProfile(target, root); err == nil {
		t.Fatal("accepted external Git metadata")
	}
}

func TestExecServerSSHPolicy(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	engine := newTestRunner(t)
	requireExecServer(t, engine)
	root := t.TempDir()
	git := filepath.Join(root, ".git")
	if err := os.Mkdir(git, 0700); err != nil {
		t.Fatal(err)
	}
	profile, err := newSSHProfile(sshTestTarget(t), root)
	if err != nil {
		t.Fatal(err)
	}
	server, err := engine.newExecServer(t.Context(), ExecServerOptions{Workspace: root, Mode: ModeStandard, RunID: "run", ssh: profile})
	if err != nil {
		t.Fatal(err)
	}
	defer server.task.Close(true)
	for _, test := range []struct {
		request execRequest
		want    string
	}{
		{execRequest{Stdin: true}, "stdin_unavailable"},
		{execRequest{WorkDir: git}, "invalid_workdir"},
	} {
		test.request.Command = "true"
		if _, code := server.start(t.Context(), test.request); code != test.want {
			t.Fatalf("got %q want %q", code, test.want)
		}
	}
	if err := os.Rename(git, git+"-old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(git, 0700); err != nil {
		t.Fatal(err)
	}
	if _, code := server.start(t.Context(), execRequest{Command: "true"}); code != "workspace_changed" {
		t.Fatalf("replaced git identity: %q", code)
	}
}
