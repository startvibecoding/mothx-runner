package runner

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func privateReadinessDir(test *testing.T) string {
	test.Helper()
	directory := test.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		test.Fatal(err)
	}
	return directory
}

func listenPing(test *testing.T, path string) *net.UnixListener {
	test.Helper()
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		test.Fatal(err)
	}
	test.Cleanup(func() { _ = listener.Close() })
	if err := listener.SetDeadline(time.Now().Add(6 * time.Second)); err != nil {
		test.Fatal(err)
	}
	return listener
}

func TestUnixReadinessReplies(test *testing.T) {
	const success = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"
	for _, sample := range []struct {
		name, response string
		want           ReadinessStatus
	}{
		{"ready", success, ServiceReady},
		{"chunked", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nOK\r\n0\r\n\r\n", ServiceReady},
		{"unauthorized", "HTTP/1.1 401 Unauthorized\r\n\r\nprivate", ServiceAccessDenied},
		{"forbidden", "HTTP/1.1 403 Forbidden\r\n\r\n", ServiceAccessDenied},
		{"redirect", "HTTP/1.1 302 Found\r\nLocation: http://invalid.invalid/\r\n\r\n", ServiceUnknown},
		{"server-error", "HTTP/1.1 503 Unavailable\r\n\r\nOK", ServiceUnknown},
		{"wrong-body", "HTTP/1.1 200 OK\r\n\r\nnot OK", ServiceUnknown},
		{"large-header", "HTTP/1.1 200 OK\r\nX-Private: " + strings.Repeat("a", pingResponseLimit) + "\r\n\r\nOK", ""},
		{"large-body", "HTTP/1.1 200 OK\r\n\r\n" + strings.Repeat("b", pingBodyLimit+1), ""},
		{"compressed", "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\nOK", ""},
		{"truncated", success[:len(success)-1], ""},
		{"extra", success + "private", ""},
		{"malformed", "private", ""},
	} {
		test.Run(sample.name, func(test *testing.T) {
			path := filepath.Join(privateReadinessDir(test), "mock.sock")
			listener := listenPing(test, path)
			probe, err := NewUnixReadinessProbe(path, uint32(os.Geteuid()))
			if err != nil {
				test.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				conn, err := listener.Accept()
				if err != nil {
					done <- err
					return
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				const want = "GET /_ping HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
				request := make([]byte, len(want))
				if _, err := io.ReadFull(conn, request); err != nil || string(request) != want {
					done <- errors.New("unexpected ping request")
					return
				}
				_, err = io.WriteString(conn, sample.response)
				done <- err
			}()
			status, err := probe.Check(test.Context())
			if status != sample.want || sample.want == "" && err != errReadinessResponse || sample.want != "" && err != nil {
				test.Fatalf("status=%q err=%v", status, err)
			}
			if serveErr := <-done; serveErr != nil {
				test.Fatal(serveErr)
			}
		})
	}
}

func TestUnixReadinessTarget(test *testing.T) {
	directory := privateReadinessDir(test)
	path := filepath.Join(directory, "mock.sock")
	listener := listenPing(test, path)
	uid := uint32(os.Geteuid())
	probe, err := NewUnixReadinessProbe(path, uid)
	if err != nil {
		test.Fatal(err)
	}
	link := filepath.Join(directory, "link")
	if err := os.Symlink(path, link); err != nil {
		test.Fatal(err)
	}
	for _, invalid := range []string{directory, "relative", link, directory + "/./mock.sock", directory + "/missing"} {
		if _, err := NewUnixReadinessProbe(invalid, uid); err != errReadinessTarget {
			test.Fatal("accepted invalid target")
		}
	}
	wrong, err := NewUnixReadinessProbe(path, uid+1)
	if err != nil || wrong.Identity() == probe.Identity() {
		test.Fatal("missing peer binding")
	}
	if _, err := wrong.Check(test.Context()); err != errReadinessTarget {
		test.Fatal(err)
	}
	conn, err := listener.Accept()
	if err != nil {
		test.Fatal(err)
	}
	defer conn.Close()
	if data, err := io.ReadAll(conn); err != nil || len(data) != 0 {
		test.Fatal("sent data to the wrong peer")
	}
	if err := listener.Close(); err != nil {
		test.Fatal(err)
	}
	if got, err := probe.Check(test.Context()); got != ServiceUnreachable || err != nil {
		test.Fatalf("removed endpoint: %s %v", got, err)
	}
	listenPing(test, path)
	if _, err := probe.Check(test.Context()); err != errReadinessTarget {
		test.Fatalf("accepted replacement: %v", err)
	}
}

func TestUnixReadinessCancel(test *testing.T) {
	path := filepath.Join(privateReadinessDir(test), "mock.sock")
	listener := listenPing(test, path)
	probe, err := NewUnixReadinessProbe(path, uint32(os.Geteuid()))
	if err != nil {
		test.Fatal(err)
	}
	ctx, cancel := context.WithCancel(test.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := probe.Check(ctx); done <- err }()
	conn, err := listener.Accept()
	if err != nil {
		test.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(conn, make([]byte, len(pingRequest))); err != nil {
		test.Fatal(err)
	}
	cancel()
	if data, err := io.ReadAll(conn); err != nil || len(data) != 0 {
		test.Fatal("connection not closed on cancellation")
	}
	if err := <-done; !errors.Is(err, context.Canceled) {
		test.Fatal(err)
	}
}
