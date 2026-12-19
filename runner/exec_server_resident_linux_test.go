package runner

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func execTestPair(t *testing.T, kind int) (*os.File, *os.File) {
	t.Helper()
	pair, err := unix.Socketpair(unix.AF_UNIX, kind|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	first := os.NewFile(uintptr(pair[0]), "first")
	second := os.NewFile(uintptr(pair[1]), "second")
	t.Cleanup(func() {
		_ = first.Close()
		_ = second.Close()
	})
	return first, second
}

func TestExecServerResidentControl(t *testing.T) {
	lease := strings.Repeat("a", 64) + " " + strings.Repeat("b", 64)
	for _, test := range []struct {
		packet string
		count  int
		kind   int
	}{
		{lease, 0, unix.SOCK_STREAM}, {lease, 2, unix.SOCK_STREAM}, {lease, 3, unix.SOCK_STREAM},
		{lease, 1, unix.SOCK_DGRAM}, {lease + "x", 1, unix.SOCK_STREAM}, {"invalid", 1, unix.SOCK_STREAM},
	} {
		parent, service := execTestPair(t, unix.SOCK_SEQPACKET)
		control, err := privateExecSocket(service, "unixpacket")
		if err != nil {
			t.Fatal(err)
		}
		_, endpoint := execTestPair(t, test.kind)
		var rights []byte
		if test.count > 0 {
			files := []int{int(endpoint.Fd()), int(endpoint.Fd()), int(endpoint.Fd())}
			rights = unix.UnixRights(files[:test.count]...)
		}
		if err := unix.Sendmsg(int(parent.Fd()), []byte(test.packet), rights, nil, 0); err != nil {
			t.Fatal(err)
		}
		_, channel, err := receiveExecChannel(control)
		_ = control.Close()
		if err == nil || channel != nil {
			t.Fatalf("accepted invalid control packet %+v", test)
		}
	}
	stream, _ := execTestPair(t, unix.SOCK_STREAM)
	if err := ServeResidentExec(t.Context(), t.TempDir(), t.TempDir(), stream); err == nil {
		t.Fatal("accepted plain stream as control socket")
	}
}

func TestExecServerResidentIsolation(t *testing.T) {
	engine := newTestRunner(t)
	requireExecServer(t, engine)
	if err := os.Chmod(engine.StateDir(), 0700); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	parent, service := execTestPair(t, unix.SOCK_SEQPACKET)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- ServeResidentExec(ctx, engine.StateDir(), root, service) }()
	run := strings.Repeat("a", 64)
	binding := execBinding{Version: 1, RunID: run, Workspace: root, Owner: strings.Repeat("b", 64), Shell: "/bin/sh", CredentialMask: []string{t.TempDir()}, ParentEnv: []string{}, EnvAllow: []string{"HOME"}}
	open := func(agent string) net.Conn {
		t.Helper()
		client, endpoint := execTestPair(t, unix.SOCK_STREAM)
		lease := run + " " + strings.Repeat(agent, 64)
		if err := unix.Sendmsg(int(parent.Fd()), []byte(lease), unix.UnixRights(int(endpoint.Fd())), nil, 0); err != nil {
			t.Fatal(err)
		}
		_ = endpoint.Close()
		conn, err := net.FileConn(client)
		_ = client.Close()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		return conn
	}
	exchange := func(conn net.Conn, request execRequest, want string) map[string]any {
		t.Helper()
		request.Version, request.ID, request.RunID = 1, request.Op, run
		if err := json.NewEncoder(conn).Encode(request); err != nil {
			t.Fatal(err)
		}
		var reply execResponse
		if err := json.NewDecoder(conn).Decode(&reply); err != nil || reply.Error != want {
			t.Fatalf("%s: %v %q", request.Op, err, reply.Error)
		}
		result, _ := reply.Result.(map[string]any)
		return result
	}
	bind := func(agent string) (net.Conn, execRequest) {
		t.Helper()
		conn := open(agent)
		if err := json.NewEncoder(conn).Encode(binding); err != nil {
			t.Fatal(err)
		}
		hello := exchange(conn, execRequest{Op: "hello"}, "")
		if hello["resident"] != true || hello["instance"] == "" || hello["binding"] == "" {
			t.Fatal("missing resident capability")
		}
		return conn, execRequest{Instance: hello["instance"].(string), Binding: hello["binding"].(string)}
	}
	closed := func(conn net.Conn) {
		t.Helper()
		if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) && !errors.Is(err, unix.ECONNRESET) {
			t.Fatalf("expected channel closure: %v", err)
		}
	}
	first, start := bind("1")
	second, status := bind("2")
	if start.Instance == status.Instance {
		t.Fatal("connections shared an instance")
	}
	start.Op, start.CallID, start.Command = "start", "call", "sleep 30"
	handle := exchange(first, start, "")["handle"].(string)
	status.Op, status.Handle = "status", handle
	exchange(second, status, "unknown_job")
	_ = second.Close()
	closed(open("2"))
	for _, agent := range []string{"3", "4"} {
		conn := open(agent)
		changed := binding
		if agent == "3" {
			changed.CredentialMask = []string{t.TempDir()}
		} else {
			changed.EnvAllow = []string{"PATH"}
		}
		if err := json.NewEncoder(conn).Encode(changed); err != nil {
			t.Fatal(err)
		}
		closed(conn)
	}
	status.Instance, status.Binding = start.Instance, start.Binding
	if exchange(first, status, "")["done"] != false {
		t.Fatal("other connections interrupted active job")
	}
	var idle []net.Conn
	for _, agent := range []string{"5", "6", "7", "8", "9", "a", "b"} {
		idle = append(idle, open(agent))
	}
	closed(open("c"))
	if exchange(first, status, "")["done"] != false {
		t.Fatal("connection limit interrupted the existing job")
	}
	_ = parent.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("control EOF did not release channels")
	}
	for _, conn := range idle {
		closed(conn)
	}
	closed(first)
	assertNoHostedTasks(t, engine.StateDir())
}
