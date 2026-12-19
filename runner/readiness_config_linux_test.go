package runner

import (
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func readinessFixture(test *testing.T) (string, string, readinessEndpoint) {
	test.Helper()
	home := privateReadinessDir(test)
	workspace := privateReadinessDir(test)
	return filepath.Join(home, "target.json"), workspace, readinessEndpoint{Socket: filepath.Join(home, "ping.sock"), UID: uint32(os.Geteuid()), PID: int32(os.Getpid()), Instance: strings.Repeat("a", 64)}
}

func writeReadinessConfig(test *testing.T, path string, endpoint readinessEndpoint) {
	test.Helper()
	data, err := json.Marshal(readinessConfig{Version: 1, Docker: &endpoint})
	if err != nil {
		test.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		test.Fatal(err)
	}
}

func TestReadinessConfigInvalidation(test *testing.T) {
	for _, change := range []string{"restart", "replace", "permissions", "removed", "workspace"} {
		test.Run(change, func(test *testing.T) {
			path, workspace, endpoint := readinessFixture(test)
			listener := listenPing(test, endpoint.Socket)
			writeReadinessConfig(test, path, endpoint)
			before, err := LoadExecReadiness(path, workspace)
			if err != nil {
				test.Fatal(err)
			}
			if before.Podman != nil || before.Docker == nil || before.valid(ExecServerOptions{binding: &execBinding{}, digest: "digest", Mode: ModeStandard, Workspace: test.TempDir()}, "bwrap") {
				test.Fatal("wrong service or workspace")
			}
			switch change {
			case "restart":
				endpoint.Instance = strings.Repeat("b", 64)
				writeReadinessConfig(test, path, endpoint)
			case "replace":
				if err := listener.Close(); err != nil {
					test.Fatal(err)
				}
				listenPing(test, endpoint.Socket)
			case "permissions":
				if err := os.Chmod(filepath.Dir(path), 0770); err != nil {
					test.Fatal(err)
				}
			case "removed":
				if err := os.Remove(path); err != nil {
					test.Fatal(err)
				}
			case "workspace":
				if err := os.Rename(workspace, workspace+"-old"); err != nil {
					test.Fatal(err)
				}
				if err := os.Mkdir(workspace, 0700); err != nil {
					test.Fatal(err)
				}
			}
			if status, err := before.Docker(test.Context()); status != "" || err != errReadinessTarget {
				test.Fatalf("old grant usable: %s %v", status, err)
			}
			after, err := LoadExecReadiness(path, workspace)
			if change == "permissions" || change == "removed" {
				if err != errReadinessTarget {
					test.Fatal("unsafe configuration accepted")
				}
			} else if err != nil || before.HostIdentity == after.HostIdentity {
				test.Fatal("target identity not rotated")
			}
		})
	}
}

func TestReadinessConfigRejectsUntrusted(test *testing.T) {
	path, workspace, endpoint := readinessFixture(test)
	listenPing(test, endpoint.Socket)
	writeReadinessConfig(test, path, endpoint)
	reject := func(configPath, root string) {
		test.Helper()
		if _, err := LoadExecReadiness(configPath, root); err != errReadinessTarget {
			test.Fatal("unsafe configuration accepted")
		}
	}
	reject(path, filepath.Dir(path))
	link := filepath.Join(filepath.Dir(path), "alias")
	if err := os.Symlink(path, link); err != nil {
		test.Fatal(err)
	}
	reject(link, workspace)
	if err := os.Chmod(path, 0640); err != nil {
		test.Fatal(err)
	}
	reject(path, workspace)
	if err := os.Chmod(path, 0600); err != nil {
		test.Fatal(err)
	}
	for _, data := range []string{`{"version":1}`, `{"version":2}`, strings.Repeat(" ", 4097)} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			test.Fatal(err)
		}
		reject(path, workspace)
	}
	endpoint.Socket = filepath.Join(workspace, "inside.sock")
	listenPing(test, endpoint.Socket)
	writeReadinessConfig(test, path, endpoint)
	reject(path, workspace)
	directory := privateReadinessDir(test)
	endpoint.Socket = filepath.Join(directory, "outside.sock")
	listenPing(test, endpoint.Socket)
	writeReadinessConfig(test, path, endpoint)
	if err := os.Chmod(directory, 0777); err != nil {
		test.Fatal(err)
	}
	reject(path, workspace)
}

func TestReadinessProcessExit(test *testing.T) {
	path, workspace, endpoint := readinessFixture(test)
	listener := listenPing(test, endpoint.Socket)
	child := exec.CommandContext(test.Context(), "/bin/cat")
	input, err := child.StdinPipe()
	if err != nil {
		test.Fatal(err)
	}
	if err := child.Start(); err != nil {
		test.Fatal(err)
	}
	defer func() {
		_ = input.Close()
		if child.ProcessState == nil {
			_ = child.Wait()
		}
	}()
	endpoint.PID = int32(child.Process.Pid)
	writeReadinessConfig(test, path, endpoint)
	profile, err := LoadExecReadiness(path, workspace)
	if err != nil {
		test.Fatal(err)
	}
	if _, err := profile.Docker(test.Context()); err != errReadinessTarget {
		test.Fatalf("wrong pid: %v", err)
	}
	conn, err := listener.Accept()
	if err != nil {
		test.Fatal(err)
	}
	defer conn.Close()
	if data, err := io.ReadAll(conn); err != nil || len(data) != 0 {
		test.Fatal("sent request to wrong PID")
	}
	if err := input.Close(); err != nil {
		test.Fatal(err)
	}
	if err := child.Wait(); err != nil {
		test.Fatal(err)
	}
	if _, err := LoadExecReadiness(path, workspace); err != errReadinessTarget {
		test.Fatalf("accepted dead process: %v", err)
	}
	if _, err := profile.Docker(test.Context()); err != errReadinessTarget {
		test.Fatalf("accepted stale profile: %v", err)
	}
}

func TestReadinessRevokeDuringCheck(test *testing.T) {
	path, workspace, endpoint := readinessFixture(test)
	listener := listenPing(test, endpoint.Socket)
	writeReadinessConfig(test, path, endpoint)
	profile, err := LoadExecReadiness(path, workspace)
	if err != nil {
		test.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := profile.Docker(test.Context()); done <- err }()
	conn, err := listener.Accept()
	if err != nil {
		test.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(conn, make([]byte, len(pingRequest))); err != nil {
		test.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		test.Fatal(err)
	}
	if _, err := io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"); err != nil {
		test.Fatal(err)
	}
	_ = conn.Close()
	if err := <-done; err != errReadinessTarget {
		test.Fatalf("accepted revoked response: %v", err)
	}
}
