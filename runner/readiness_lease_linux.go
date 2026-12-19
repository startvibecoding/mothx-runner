package runner

import (
	"crypto/sha256"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

func readinessLock(data []byte) unix.Flock_t {
	digest := sha256.Sum256(data)
	return unix.Flock_t{Type: unix.F_WRLCK, Whence: io.SeekStart, Start: int64(binary.BigEndian.Uint32(digest[:4])), Len: 1}
}

func activateReadiness(file *os.File, data []byte) error {
	lock := readinessLock(data)
	return unix.FcntlFlock(file.Fd(), unix.F_OFD_SETLK, &lock)
}

func readinessLockMatches(file *os.File, data []byte, active bool) bool {
	expected := readinessLock(data)
	actual := expected
	if !active {
		actual.Start = 0
		actual.Len = 0
	}
	if unix.FcntlFlock(file.Fd(), unix.F_OFD_GETLK, &actual) != nil {
		return false
	}
	if !active {
		return actual.Type == unix.F_UNLCK
	}
	return actual.Type == unix.F_WRLCK && actual.Pid == -1 && actual.Start == expected.Start && actual.Len == expected.Len
}

func inspectPublication(directory int, path, workspace string) (*ReadinessPublication, error) {
	var entry unix.Stat_t
	if unix.Fstatat(directory, filepath.Base(path), &entry, unix.AT_SYMLINK_NOFOLLOW) != nil || entry.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, errReadinessTarget
	}
	descriptor, err := unix.Openat(directory, filepath.Base(path), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, errReadinessTarget
	}
	file := os.NewFile(uintptr(descriptor), path)
	defer file.Close()
	var info unix.Stat_t
	if unix.Fstat(descriptor, &info) != nil || info.Dev != entry.Dev || info.Ino != entry.Ino || info.Nlink != 1 || !trustedReadinessOwner(info.Uid) || info.Mode&07777 != 0600 {
		return nil, errReadinessTarget
	}
	data, err := io.ReadAll(io.LimitReader(file, 4097))
	if err != nil {
		return nil, errReadinessTarget
	}
	config, err := parseReadinessConfig(data, workspace)
	if err != nil || config.Version != managedReadinessVersion || !readinessLockMatches(file, data, false) {
		return nil, errReadinessTarget
	}
	return &ReadinessPublication{path: path, workspace: workspace, file: info, digest: sha256.Sum256(data)}, nil
}

func InspectStaleReadiness(configPath, workspace string) (*ReadinessPublication, error) {
	if _, err := readinessWorkspace(configPath, workspace); err != nil {
		return nil, err
	}
	directory, err := lockReadinessParent(configPath)
	if err != nil {
		return nil, err
	}
	defer unix.Close(directory)
	return inspectPublication(directory, configPath, workspace)
}
