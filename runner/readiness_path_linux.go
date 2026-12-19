package runner

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

func trustedReadinessOwner(uid uint32) bool {
	return uid == 0 || uid == uint32(os.Geteuid())
}

func openReadinessFile(path string, kind uint32) (int, string, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return -1, "", errReadinessTarget
	}
	components := strings.Split(path[1:], "/")
	how := &unix.OpenHow{Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS}
	descriptor, err := unix.Openat2(unix.AT_FDCWD, "/", how)
	if err != nil {
		return -1, "", err
	}
	identity := sha256.New()
	for index, component := range components {
		var directory unix.Stat_t
		if unix.Fstat(descriptor, &directory) != nil || directory.Mode&unix.S_IFMT != unix.S_IFDIR || !trustedReadinessOwner(directory.Uid) {
			unix.Close(descriptor)
			return -1, "", errReadinessTarget
		}
		stickyAncestor := directory.Uid == 0 && directory.Mode&unix.S_ISVTX != 0 && index < len(components)-1
		if directory.Mode&0022 != 0 && !stickyAncestor {
			unix.Close(descriptor)
			return -1, "", errReadinessTarget
		}
		fmt.Fprintf(identity, "dir:%d:%d:%d:%d:%d;", directory.Dev, directory.Ino, directory.Mode, directory.Uid, directory.Gid)
		child, err := unix.Openat2(descriptor, component, how)
		unix.Close(descriptor)
		if err != nil {
			return -1, "", err
		}
		descriptor = child
	}
	var info unix.Stat_t
	if unix.Fstat(descriptor, &info) != nil || info.Mode&unix.S_IFMT != kind || info.Nlink != 1 || !trustedReadinessOwner(info.Uid) || kind == unix.S_IFREG && info.Mode&0077 != 0 {
		unix.Close(descriptor)
		return -1, "", errReadinessTarget
	}
	fmt.Fprintf(identity, "file:%d:%d:%d:%d:%d:%d:%d:%s", info.Dev, info.Ino, info.Mode, info.Uid, info.Gid, info.Ctim.Sec, info.Ctim.Nsec, path)
	return descriptor, fmt.Sprintf("%x", identity.Sum(nil)), nil
}
