package runner

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/sys/unix"
)

type ReadinessService struct {
	Socket string
	UID    uint32
	PID    int32
}

type ReadinessServices struct {
	Docker *ReadinessService
	Podman *ReadinessService
}

type ReadinessPublication struct {
	mu        sync.Mutex
	path      string
	workspace string
	lease     *os.File
	file      unix.Stat_t
	digest    [sha256.Size]byte
	revoked   bool
}

func (service *ReadinessService) endpoint() *readinessEndpoint {
	if service == nil {
		return nil
	}
	var instance [32]byte
	rand.Read(instance[:])
	return &readinessEndpoint{Socket: service.Socket, UID: service.UID, PID: service.PID, Instance: hex.EncodeToString(instance[:])}
}

func lockReadinessParent(path string) (int, error) {
	parent, _, err := openReadinessParent(path)
	if err != nil {
		return -1, errReadinessTarget
	}
	defer unix.Close(parent)
	directory, err := unix.Openat(parent, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, errReadinessTarget
	}
	if err := unix.Flock(directory, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		unix.Close(directory)
		return -1, err
	}
	return directory, nil
}

func PublishExecReadiness(configPath, workspace string, services ReadinessServices) (*ReadinessPublication, error) {
	return publishExecReadiness(configPath, workspace, services, unix.Fsync)
}

func publishExecReadiness(configPath, workspace string, services ReadinessServices, syncFD func(int) error) (*ReadinessPublication, error) {
	root, err := readinessWorkspace(configPath, workspace)
	if err != nil {
		return nil, err
	}
	config := readinessConfig{Version: managedReadinessVersion, Docker: services.Docker.endpoint(), Podman: services.Podman.endpoint()}
	target, err := config.publicationTarget(workspace, root)
	if err != nil {
		return nil, errReadinessTarget
	}
	config.Target = target.identity
	data, err := json.Marshal(config)
	if err != nil {
		return nil, errReadinessTarget
	}
	if _, err := parseReadinessConfig(data, workspace); err != nil {
		return nil, errReadinessTarget
	}
	directory, err := lockReadinessParent(configPath)
	if err != nil {
		return nil, err
	}
	defer unix.Close(directory)
	temp := ".readiness-" + rand.Text()
	descriptor, err := unix.Openat(directory, temp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	staged := true
	defer func() {
		if staged {
			_ = unix.Unlinkat(directory, temp, 0)
		}
	}()
	file := os.NewFile(uintptr(descriptor), temp)
	defer func() {
		if file != nil {
			_ = file.Close()
		}
	}()
	if err := file.Chmod(0600); err != nil {
		return nil, err
	}
	if _, err := file.Write(data); err != nil {
		return nil, err
	}
	if err := syncFD(int(file.Fd())); err != nil {
		return nil, err
	}
	name := filepath.Base(configPath)
	if err := unix.Renameat2(directory, temp, directory, name, unix.RENAME_NOREPLACE); err != nil {
		return nil, err
	}
	staged = false
	publication := &ReadinessPublication{path: configPath, workspace: workspace, digest: sha256.Sum256(data)}
	if err := unix.Fstat(int(file.Fd()), &publication.file); err != nil {
		return nil, err
	}
	if err := syncFD(directory); err != nil {
		return publication, err
	}
	if err := activateReadiness(file, data); err != nil {
		return publication, err
	}
	publication.lease = file
	file = nil
	return publication, nil
}

func (publication *ReadinessPublication) Revoke() error {
	return publication.revoke(unix.Fsync)
}

func (publication *ReadinessPublication) revoke(syncFD func(int) error) error {
	publication.mu.Lock()
	defer publication.mu.Unlock()
	if publication.revoked {
		return nil
	}
	if publication.lease != nil {
		err := publication.lease.Close()
		publication.lease = nil
		if err != nil {
			return err
		}
	}
	directory, err := lockReadinessParent(publication.path)
	if err != nil {
		return err
	}
	defer unix.Close(directory)
	name := filepath.Base(publication.path)
	live, err := inspectPublication(directory, publication.path, publication.workspace)
	if err != nil || live.digest != publication.digest {
		return errReadinessTarget
	}
	current := live.file
	saved := publication.file
	if current.Dev != saved.Dev || current.Ino != saved.Ino || current.Ctim != saved.Ctim {
		return errReadinessTarget
	}
	if err := unix.Unlinkat(directory, name, 0); err != nil {
		return err
	}
	if err := syncFD(directory); err != nil {
		return errors.Join(errors.New("readiness revocation durability unconfirmed"), err)
	}
	publication.revoked = true
	return nil
}
