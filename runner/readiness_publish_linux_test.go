package runner

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func publicationFixture(test *testing.T) (string, string, ReadinessServices) {
	test.Helper()
	path, workspace, endpoint := readinessFixture(test)
	listenPing(test, endpoint.Socket)
	return path, workspace, ReadinessServices{Docker: &ReadinessService{Socket: endpoint.Socket, UID: endpoint.UID, PID: endpoint.PID}}
}

func TestManagedReadinessPinnedTarget(test *testing.T) {
	path, workspace, endpoint := readinessFixture(test)
	listener := listenPing(test, endpoint.Socket)
	manual := path + ".v1"
	writeReadinessConfig(test, manual, endpoint)
	if _, err := LoadManagedExecReadiness(manual, workspace); err == nil {
		test.Fatal("managed reader accepted a manual configuration")
	}
	services := ReadinessServices{Podman: &ReadinessService{Socket: endpoint.Socket, UID: endpoint.UID, PID: endpoint.PID}}
	publication, err := PublishExecReadiness(path, workspace, services)
	if err != nil {
		test.Fatal(err)
	}
	profile, err := LoadManagedExecReadiness(path, workspace)
	if err != nil || profile.Podman == nil || profile.Docker != nil {
		test.Fatalf("load: %v", err)
	}
	if _, err := LoadManagedExecReadiness(path, privateReadinessDir(test)); err == nil {
		test.Fatal("accepted a different workspace")
	}
	if err := listener.Close(); err != nil {
		test.Fatal(err)
	}
	listenPing(test, endpoint.Socket)
	if _, err := LoadExecReadiness(path, workspace); err == nil {
		test.Fatal("accepted replacement listener without republication")
	}
	if err := publication.Revoke(); err != nil {
		test.Fatal(err)
	}
}

func TestReadinessPublicationRotation(test *testing.T) {
	path, workspace, services := publicationFixture(test)
	publish := func() (*ReadinessPublication, *ExecReadiness, string) {
		test.Helper()
		publication, err := PublishExecReadiness(path, workspace, services)
		if err != nil {
			test.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0600 {
			test.Fatal("configuration is not private")
		}
		profile, err := LoadExecReadiness(path, workspace)
		if err != nil {
			test.Fatal(err)
		}
		data, err := os.ReadFile(path)
		var config readinessConfig
		if err != nil || json.Unmarshal(data, &config) != nil || config.Docker == nil || len(config.Docker.Instance) != 64 {
			test.Fatal("invalid published instance")
		}
		return publication, profile, config.Docker.Instance
	}
	old, profile, instance := publish()
	if _, err := PublishExecReadiness(path, workspace, services); !errors.Is(err, os.ErrExist) {
		test.Fatalf("overwrote live target: %v", err)
	}
	if err := old.Revoke(); err != nil {
		test.Fatal(err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		test.Fatal("config not revoked")
	}
	if _, err := profile.Docker(test.Context()); err != errReadinessTarget {
		test.Fatal("revoked profile remained active")
	}
	current, fresh, nextInstance := publish()
	if instance == nextInstance || profile.HostIdentity == fresh.HostIdentity {
		test.Fatal("reused previous instance")
	}
	if _, err := profile.Docker(test.Context()); err != errReadinessTarget {
		test.Fatal("old probe followed the restart")
	}
	if err := old.Revoke(); err != nil {
		test.Fatal(err)
	}
	if live, err := LoadExecReadiness(path, workspace); err != nil || live.HostIdentity != fresh.HostIdentity {
		test.Fatal("late cleanup removed new instance")
	}
	if err := current.Revoke(); err != nil {
		test.Fatal(err)
	}
}

func TestReadinessPublicationFencing(test *testing.T) {
	path, workspace, services := publicationFixture(test)
	old, err := PublishExecReadiness(path, workspace, services)
	if err != nil {
		test.Fatal(err)
	}
	if err := os.Rename(path, path+".old"); err != nil {
		test.Fatal(err)
	}
	current, err := PublishExecReadiness(path, workspace, services)
	if err != nil {
		test.Fatal(err)
	}
	if err := old.Revoke(); err == nil {
		test.Fatal("removed another publisher's target")
	}
	if err := os.Remove(services.Docker.Socket); err != nil {
		test.Fatal(err)
	}
	if err := current.Revoke(); err != nil {
		test.Fatalf("cannot revoke after listener disappeared: %v", err)
	}
}

func TestReadinessPublicationFailure(test *testing.T) {
	path, workspace, services := publicationFixture(test)
	directory := filepath.Dir(path)
	invalid := *services.Docker
	invalid.PID = 0
	if _, err := PublishExecReadiness(path, workspace, ReadinessServices{Docker: services.Docker, Podman: &invalid}); err == nil {
		test.Fatal("partial configuration accepted")
	}
	if _, err := PublishExecReadiness(filepath.Join(workspace, "target.json"), workspace, services); err == nil {
		test.Fatal("published under workspace")
	}
	if err := os.Chmod(directory, 0770); err != nil {
		test.Fatal(err)
	}
	if _, err := PublishExecReadiness(path, workspace, services); err == nil {
		test.Fatal("published to unsafe directory")
	}
	if err := os.Chmod(directory, 0700); err != nil {
		test.Fatal(err)
	}
	if err := os.Symlink("missing", path); err != nil {
		test.Fatal(err)
	}
	if _, err := PublishExecReadiness(path, workspace, services); err == nil {
		test.Fatal("replaced symlink")
	}
	if link, err := os.Readlink(path); err != nil || link != "missing" {
		test.Fatal("symlink changed")
	}
	if entries, err := os.ReadDir(directory); err != nil || len(entries) != 2 {
		test.Fatalf("unexpected files %v: %v", entries, err)
	}
}

func TestReadinessPublicationConcurrent(test *testing.T) {
	path, workspace, services := publicationFixture(test)
	var workers sync.WaitGroup
	winners := make(chan *ReadinessPublication, 8)
	for range cap(winners) {
		workers.Go(func() {
			publication, err := PublishExecReadiness(path, workspace, services)
			if err == nil {
				winners <- publication
			}
		})
	}
	workers.Wait()
	if len(winners) != 1 {
		test.Fatalf("got %d successful publishers", len(winners))
	}
	winner := <-winners
	for range cap(winners) {
		workers.Go(func() {
			if err := winner.Revoke(); err != nil {
				test.Error(err)
			}
		})
	}
	workers.Wait()
	if entries, err := os.ReadDir(filepath.Dir(path)); err != nil || len(entries) != 1 {
		test.Fatalf("unexpected files %v: %v", entries, err)
	}
}
