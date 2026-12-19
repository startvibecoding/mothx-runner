package runner

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestReadinessPublisherHelper(test *testing.T) {
	path := os.Getenv("RUNNER_TEST_PUBLICATION")
	if path == "" {
		return
	}
	services := ReadinessServices{Docker: &ReadinessService{Socket: filepath.Join(filepath.Dir(path), "ping.sock"), UID: uint32(os.Geteuid()), PID: int32(os.Getppid())}}
	publication, err := PublishExecReadiness(path, os.Getenv("RUNNER_TEST_WORKSPACE"), services)
	if err != nil {
		os.Exit(3)
	}
	fmt.Println("published")
	var signal [1]byte
	_, _ = os.Stdin.Read(signal[:])
	runtime.KeepAlive(publication)
	os.Exit(4)
}

func TestReadinessPublisherCrash(test *testing.T) {
	path, workspace, services := publicationFixture(test)
	ctx, cancel := context.WithTimeout(test.Context(), 10*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestReadinessPublisherHelper$")
	child.Env = append(os.Environ(), "RUNNER_TEST_PUBLICATION="+path, "RUNNER_TEST_WORKSPACE="+workspace)
	input, err := child.StdinPipe()
	if err != nil {
		test.Fatal(err)
	}
	defer input.Close()
	output, err := child.StdoutPipe()
	if err != nil {
		test.Fatal(err)
	}
	if err := child.Start(); err != nil {
		test.Fatal(err)
	}
	defer func() {
		if child.ProcessState == nil {
			cancel()
			_ = child.Wait()
		}
	}()
	if line, err := bufio.NewReader(output).ReadString('\n'); err != nil || line != "published\n" {
		test.Fatalf("publish %q: %v", line, err)
	}
	before, err := LoadExecReadiness(path, workspace)
	if err != nil {
		test.Fatal(err)
	}
	if _, err := InspectStaleReadiness(path, workspace); err == nil {
		test.Fatal("live publisher marked stale")
	}
	if err := child.Process.Kill(); err != nil {
		test.Fatal(err)
	}
	if err := child.Wait(); err == nil || ctx.Err() != nil {
		test.Fatal("unexpected child exit")
	}
	if _, err := LoadExecReadiness(path, workspace); err != errReadinessTarget {
		test.Fatal("loaded abandoned config")
	}
	if _, err := before.Docker(test.Context()); err != errReadinessTarget {
		test.Fatal("old approval survived publisher crash")
	}
	if _, err := PublishExecReadiness(path, workspace, services); !errors.Is(err, os.ErrExist) {
		test.Fatal("unexpected automatic replacement")
	}
	stale, err := InspectStaleReadiness(path, workspace)
	if err != nil {
		test.Fatal(err)
	}
	late, err := InspectStaleReadiness(path, workspace)
	if err != nil {
		test.Fatal(err)
	}
	if err := stale.Revoke(); err != nil {
		test.Fatal(err)
	}
	replacement, err := PublishExecReadiness(path, workspace, services)
	if err != nil {
		test.Fatal(err)
	}
	if err := late.Revoke(); err == nil {
		test.Fatal("stale cleanup deleted replacement")
	}
	after, err := LoadExecReadiness(path, workspace)
	if err != nil || after.HostIdentity == before.HostIdentity {
		test.Fatal("missing fresh target")
	}
	if err := replacement.Revoke(); err != nil {
		test.Fatal(err)
	}
}

func TestReadinessPublicationSyncFailure(test *testing.T) {
	for _, phase := range []string{"file", "directory", "revoke"} {
		test.Run(phase, func(test *testing.T) {
			path, workspace, services := publicationFixture(test)
			calls := 0
			syncFD := func(descriptor int) error {
				calls++
				if calls == 2 {
					if _, err := LoadExecReadiness(path, workspace); err == nil {
						test.Fatal("active before directory sync")
					}
				}
				if calls == 1 && phase == "file" || calls == 2 && phase == "directory" || calls == 3 && phase == "revoke" {
					return unix.EIO
				}
				return unix.Fsync(descriptor)
			}
			publication, err := publishExecReadiness(path, workspace, services, syncFD)
			if phase == "revoke" {
				if err != nil {
					test.Fatal(err)
				}
				profile, err := LoadExecReadiness(path, workspace)
				if err != nil {
					test.Fatal(err)
				}
				if err := publication.revoke(syncFD); !errors.Is(err, unix.EIO) {
					test.Fatalf("missing sync failure: %v", err)
				}
				if _, err := profile.Docker(test.Context()); err != errReadinessTarget {
					test.Fatal("authorization survived sync failure")
				}
			} else if !errors.Is(err, unix.EIO) {
				test.Fatalf("unexpected publish result: %v", err)
			}
			if _, err := LoadExecReadiness(path, workspace); err == nil {
				test.Fatal("unconfirmed profile active")
			}
			if phase == "directory" {
				if publication == nil {
					test.Fatal("missing cleanup handle")
				}
				if err := publication.Revoke(); err != nil {
					test.Fatal(err)
				}
			}
			if entries, err := os.ReadDir(filepath.Dir(path)); err != nil || len(entries) != 1 {
				test.Fatalf("unexpected files %v %v", entries, err)
			}
		})
	}
}

func TestReadinessRevocationLockConflict(test *testing.T) {
	path, workspace, services := publicationFixture(test)
	publication, err := PublishExecReadiness(path, workspace, services)
	if err != nil {
		test.Fatal(err)
	}
	directory, err := lockReadinessParent(path)
	if err != nil {
		test.Fatal(err)
	}
	err = publication.Revoke()
	unix.Close(directory)
	if !errors.Is(err, unix.EWOULDBLOCK) {
		test.Fatalf("expected lock conflict: %v", err)
	}
	if _, err := LoadExecReadiness(path, workspace); err == nil {
		test.Fatal("blocked revocation kept authorization")
	}
	if err := publication.Revoke(); err != nil {
		test.Fatal(err)
	}
}

func TestReadinessInspectRejectsUnknown(test *testing.T) {
	path, workspace, endpoint := readinessFixture(test)
	writeReadinessConfig(test, path, endpoint)
	if _, err := InspectStaleReadiness(path, workspace); err == nil {
		test.Fatal("manual v1 config considered stale")
	}
	if err := os.WriteFile(path, []byte(`{"version":2,"docker":{}}`), 0600); err != nil {
		test.Fatal(err)
	}
	if _, err := InspectStaleReadiness(path, workspace); err == nil {
		test.Fatal("malformed config considered stale")
	}
}
