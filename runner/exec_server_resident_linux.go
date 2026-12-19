package runner

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sync"

	"github.com/startvibecoding/mothx-runner/internal/policy"
	"golang.org/x/sys/unix"
)

var residentLease = regexp.MustCompile(`^[a-f0-9]{64} [a-f0-9]{64}$`)

func privateExecSocket(file *os.File, network string) (*net.UnixConn, error) {
	invalid := errors.New("expected a private exec-server socket pair")
	if file == nil {
		return nil, invalid
	}
	conn, err := net.FileConn(file)
	_ = file.Close()
	if err != nil {
		return nil, invalid
	}
	socket, ok := conn.(*net.UnixConn)
	if !ok || socket.LocalAddr().Network() != network || socket.RemoteAddr() == nil || socket.LocalAddr().String() != "@" || socket.RemoteAddr().String() != "@" {
		_ = conn.Close()
		return nil, invalid
	}
	return socket, nil
}

func receiveExecChannel(control *net.UnixConn) (string, *net.UnixConn, error) {
	var data [129]byte
	rights := make([]byte, unix.CmsgSpace(4))
	count, size, flags, _, err := control.ReadMsgUnix(data[:], rights)
	if err != nil {
		return "", nil, err
	}
	if count == 0 && size == 0 {
		return "", nil, io.EOF
	}
	invalid := errors.New("invalid resident exec-server control packet")
	messages, err := unix.ParseSocketControlMessage(rights[:size])
	if err != nil {
		return "", nil, invalid
	}
	var descriptors []int
	for index := range messages {
		files, err := unix.ParseUnixRights(&messages[index])
		if err == nil {
			descriptors = append(descriptors, files...)
		}
	}
	if flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || len(descriptors) != 1 || len(messages) != 1 || count != len(data) || !residentLease.Match(data[:]) {
		for _, descriptor := range descriptors {
			_ = unix.Close(descriptor)
		}
		return "", nil, invalid
	}
	channel, err := privateExecSocket(os.NewFile(uintptr(descriptors[0]), "exec-channel"), "unix")
	return string(data[:]), channel, err
}

func ServeResidentExec(ctx context.Context, stateDir, workspace string, input *os.File) error {
	control, err := privateExecSocket(input, "unixpacket")
	if err != nil {
		return err
	}
	defer control.Close()
	root, err := policy.Canonical(workspace)
	if err != nil || root != workspace || !filepath.IsAbs(root) || root == filepath.Dir(root) {
		return errors.New("invalid resident exec-server workspace")
	}
	info, err := os.Stat(root)
	if err != nil || !info.IsDir() {
		return errors.New("missing resident exec-server workspace")
	}
	state, err := policy.Canonical(stateDir)
	if err != nil || state != stateDir || !filepath.IsAbs(state) || policy.Overlaps(root, state) {
		return errors.New("invalid resident exec-server state directory")
	}
	storage, err := os.Stat(state)
	if err != nil || !storage.IsDir() || storage.Mode().Perm()&0077 != 0 {
		return errors.New("resident exec-server requires private storage")
	}
	service, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(service, func() { _ = control.Close() })
	var workers sync.WaitGroup
	defer func() {
		cancel()
		stop()
		workers.Wait()
	}()
	boundary := &execResidentPolicy{root: info}
	seen := make(map[string]bool)
	active := make(chan struct{}, execActiveLimit)
	for {
		lease, channel, err := receiveExecChannel(control)
		if err != nil {
			if errors.Is(err, io.EOF) || ctx.Err() != nil {
				return nil
			}
			return err
		}
		if seen[lease] || len(seen) >= execRecordLimit {
			_ = channel.Close()
			continue
		}
		seen[lease] = true
		select {
		case active <- struct{}{}:
		default:
			_ = channel.Close()
			continue
		}
		workers.Go(func() {
			defer func() { <-active }()
			opts := ExecServerOptions{Workspace: workspace, Mode: ModeStandard, RunID: lease[:64], resident: boundary}
			_ = ServeBoundExec(service, state, opts, channel, channel)
		})
	}
}
