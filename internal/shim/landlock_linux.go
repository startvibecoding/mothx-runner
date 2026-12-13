//go:build linux

package shim

import (
	"encoding/binary"
	"fmt"
	"syscall"
	"unsafe"
)

// Landlock syscall numbers are the same on every Linux architecture.
const (
	sysLandlockCreateRuleset = 444
	sysLandlockAddRule       = 445
	sysLandlockRestrictSelf  = 446

	llCreateRulesetVersion = 1
	llRulePathBeneath      = 1

	// oPath is O_PATH; the syscall package does not name it.
	oPath = 0x200000
)

// Filesystem access bits, in the order the kernel defines them.
const (
	llExecute    uint64 = 1 << 0
	llWriteFile  uint64 = 1 << 1
	llReadFile   uint64 = 1 << 2
	llReadDir    uint64 = 1 << 3
	llRemoveDir  uint64 = 1 << 4
	llRemoveFile uint64 = 1 << 5
	llMakeChar   uint64 = 1 << 6
	llMakeDir    uint64 = 1 << 7
	llMakeReg    uint64 = 1 << 8
	llMakeSock   uint64 = 1 << 9
	llMakeFifo   uint64 = 1 << 10
	llMakeBlock  uint64 = 1 << 11
	llMakeSym    uint64 = 1 << 12
	llRefer      uint64 = 1 << 13 // ABI 2
	llTruncate   uint64 = 1 << 14 // ABI 3
)

// landlockWriteBits are the access rights this layer handles: everything that
// mutates the filesystem. Reads and execution are deliberately not handled,
// so they stay unrestricted.
const landlockWriteBits = llWriteFile | llRemoveDir | llRemoveFile |
	llMakeChar | llMakeDir | llMakeReg | llMakeSock | llMakeFifo | llMakeBlock | llMakeSym

// landlockVersion reports the ABI version available on this kernel.
func landlockVersion() (int, error) {
	r, _, errno := syscall.Syscall6(sysLandlockCreateRuleset, 0, 0, llCreateRulesetVersion, 0, 0, 0)
	if errno != 0 {
		return 0, errno
	}
	return int(r), nil
}

func createRuleset(handled uint64) (int, error) {
	attr := handled
	r, _, errno := syscall.Syscall6(sysLandlockCreateRuleset,
		uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr), 0, 0, 0, 0)
	if errno != 0 {
		return -1, errno
	}
	return int(r), nil
}

// addRulePathBeneath grants access beneath an opened directory.
//
// The kernel expects a packed 12-byte struct (u64 access, s32 parent_fd), so
// the buffer is built by hand instead of relying on Go's alignment.
func addRulePathBeneath(rulesetFD, pathFD int, allowed uint64) error {
	var buf [12]byte
	binary.NativeEndian.PutUint64(buf[0:8], allowed)
	binary.NativeEndian.PutUint32(buf[8:12], uint32(pathFD))

	_, _, errno := syscall.Syscall6(sysLandlockAddRule,
		uintptr(rulesetFD), llRulePathBeneath, uintptr(unsafe.Pointer(&buf[0])),
		0, 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

func restrictSelf(rulesetFD int) error {
	_, _, errno := syscall.Syscall(sysLandlockRestrictSelf, uintptr(rulesetFD), 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

// applyLandlock installs one write-scope layer.
//
// Landlock is allow-list only: a path outside the write roots is denied, and
// a read-only carve-out inside an allowed root cannot be expressed. That
// limitation is why the landlock backend reports a partial enforcement.
func applyLandlock(spec *LandlockSpec) error {
	if spec == nil {
		return nil
	}

	version, err := landlockVersion()
	if err != nil {
		return fmt.Errorf("landlock unavailable: %w", err)
	}

	handled := landlockWriteBits
	if version >= 2 {
		handled |= llRefer
	}
	if version >= 3 {
		handled |= llTruncate
	}

	rulesetFD, err := createRuleset(handled)
	if err != nil {
		return fmt.Errorf("landlock create ruleset: %w", err)
	}
	defer syscall.Close(rulesetFD)

	for _, root := range spec.WriteRoots {
		pathFD, err := syscall.Open(root, oPath|syscall.O_CLOEXEC, 0)
		if err != nil {
			return fmt.Errorf("landlock open %s: %w", root, err)
		}
		if err := addRulePathBeneath(rulesetFD, pathFD, handled); err != nil {
			syscall.Close(pathFD)
			return fmt.Errorf("landlock rule %s: %w", root, err)
		}
		if err := syscall.Close(pathFD); err != nil {
			return fmt.Errorf("landlock close %s: %w", root, err)
		}
	}

	// Landlock requires no_new_privs: the restriction is self-imposed and
	// must not be undoable by a setuid binary.
	if err := setNoNewPrivs(); err != nil {
		return err
	}
	if err := restrictSelf(rulesetFD); err != nil {
		return fmt.Errorf("landlock restrict self: %w", err)
	}
	return nil
}
